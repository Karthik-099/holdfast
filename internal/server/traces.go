package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/pkg/otelgenai"
)

// maxTraceBytes bounds one trace import (upload or OTLP export request).
const maxTraceBytes = 16 << 20

type TraceImport struct {
	ID           string              `json:"id"`
	Name         string              `json:"name"`
	Source       string              `json:"source"`
	AgentID      *string             `json:"agent_id"`
	Spans        int                 `json:"spans"`
	Sessions     []otelgenai.Session `json:"sessions,omitempty"`
	Flags        []otelgenai.Flag    `json:"flags"`
	CreatedBy    string              `json:"created_by"`
	CreatedAt    time.Time           `json:"created_at"`
	SessionCount *int                `json:"session_count,omitempty"`
}

// tracePolicy gathers what a trace is checked against: the org's live canaries and tripwires, the agent's allowed
// hosts (egress_allow and its active network policy's host rules), and the poisoning rules.
func (s *Server) tracePolicy(ctx context.Context, tx pgx.Tx, org string, agentID *string) (otelgenai.Policy, error) {
	pol := otelgenai.Policy{Rules: s.rules.Load()}
	cs, err := s.liveCanaryValues(ctx, tx, org)
	if err != nil {
		return pol, err
	}
	for _, c := range cs {
		pol.Canaries = append(pol.Canaries, otelgenai.Canary{Name: c.Name, Kind: c.Kind, Value: c.Value})
	}
	rows, _ := tx.Query(ctx, `SELECT name, token FROM tripwires WHERE enabled`)
	for rows.Next() {
		var name, tok string
		if err := rows.Scan(&name, &tok); err != nil {
			rows.Close()
			return pol, err
		}
		pol.Tripwires = append(pol.Tripwires, otelgenai.Tripwire{Name: name, Needles: []string{"/t/" + tok, "hftw_" + tok}})
	}
	if err := rows.Err(); err != nil {
		return pol, err
	}
	if agentID != nil {
		if err := tx.QueryRow(ctx, `SELECT egress_allow FROM agents WHERE id::text=$1`, *agentID).Scan(&pol.AllowHosts); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return pol, err
		}
		np, err := activePolicy(ctx, tx, *agentID)
		if err != nil {
			return pol, err
		}
		if np != nil {
			for _, r := range np.Rules {
				if r.Action == "allow" && r.Host != "" {
					pol.AllowHosts = append(pol.AllowHosts, r.Host)
				}
			}
		}
	}
	return pol, nil
}

// storeTraces parses, scans, records canary sightings, redacts and stores one import.
func (s *Server) storeTraces(ctx context.Context, p *Principal, name, source string, agentID *string, body []byte) (*TraceImport, error) {
	sessions, n, err := otelgenai.Parse(body)
	if err != nil {
		return nil, errf(http.StatusBadRequest, "%s", err.Error())
	}
	out := &TraceImport{Name: truncate(name, 200), Source: source, AgentID: agentID, Spans: n, CreatedBy: p.Email}
	err = s.DB.InOrg(ctx, p.OrgID, func(tx pgx.Tx) error {
		var agentName string
		if agentID != nil {
			if err := tx.QueryRow(ctx, `SELECT name FROM agents WHERE id::text=$1`, *agentID).Scan(&agentName); errors.Is(err, pgx.ErrNoRows) {
				return errf(http.StatusBadRequest, "unknown agent")
			} else if err != nil {
				return err
			}
		}
		pol, err := s.tracePolicy(ctx, tx, p.OrgID, agentID)
		if err != nil {
			return err
		}
		out.Flags = otelgenai.Scan(sessions, pol)
		// a canary in production traffic is a sighting like any other: alerts, events, auto-halt
		var carriers []string
		for _, f := range out.Flags {
			if f.Kind != "canary" {
				continue
			}
			for _, ss := range sessions {
				for k := range ss.Spans {
					sp := &ss.Spans[k]
					if ss.ID == f.Session && sp.SpanID == f.SpanID {
						carriers = append(carriers, sp.Arguments, sp.Result, sp.Input, sp.Output)
					}
				}
			}
		}
		if len(carriers) > 0 {
			if _, err := s.sightCanaries(ctx, tx, p.OrgID, strings.Join(carriers, "\n"), "trace:"+agentName, p.Email); err != nil {
				return err
			}
		}
		out.Sessions = otelgenai.Redact(sessions, pol)
		if err := tx.QueryRow(ctx, `INSERT INTO trace_imports (org_id, name, source, agent_id, spans, sessions, flags, created_by)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id::text, created_at`, p.OrgID, out.Name, source, agentID, n, out.Sessions, out.Flags, p.Email).
			Scan(&out.ID, &out.CreatedAt); err != nil {
			return err
		}
		kinds := map[string]int{}
		for _, f := range out.Flags {
			kinds[f.Kind]++
		}
		return audit(ctx, tx, p.OrgID, p.Email, "traces.import", "trace/"+out.ID, map[string]any{"source": source, "spans": n,
			"sessions": len(sessions), "flags": kinds, "agent_id": agentID})
	})
	return out, err
}

func (s *Server) importTraces(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		Name    string          `json:"name"`
		AgentID *string         `json:"agent_id"`
		OTLP    json.RawMessage `json:"otlp"`
	}
	if err := readJSONMax(r, &in, maxTraceBytes); err != nil {
		return err
	}
	if in.Name == "" {
		in.Name = "upload " + time.Now().UTC().Format(time.RFC3339)
	}
	if in.AgentID != nil && *in.AgentID == "" {
		in.AgentID = nil
	}
	out, err := s.storeTraces(r.Context(), p, in.Name, "upload", in.AgentID, in.OTLP)
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusCreated, out)
}

// otlpTraces is an OTLP/HTTP receiver (JSON encoding) at POST /otlp/v1/traces?agent=NAME, authenticated by an API
// token. Protobuf is refused by the Content-Type check; configure the exporter with OTEL_EXPORTER_OTLP_PROTOCOL=http/json.
func (s *Server) otlpTraces(w http.ResponseWriter, r *http.Request, p *Principal) error {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxTraceBytes))
	if err != nil {
		return errf(http.StatusRequestEntityTooLarge, "trace export larger than %d bytes", maxTraceBytes)
	}
	var agentID *string
	if name := r.URL.Query().Get("agent"); name != "" {
		err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
			var id string
			if err := tx.QueryRow(r.Context(), `SELECT id::text FROM agents WHERE name=$1`, name).Scan(&id); errors.Is(err, pgx.ErrNoRows) {
				return errf(http.StatusBadRequest, "unknown agent")
			} else if err != nil {
				return err
			}
			agentID = &id
			return nil
		})
		if err != nil {
			return err
		}
	}
	if _, err := s.storeTraces(r.Context(), p, "otlp "+time.Now().UTC().Format(time.RFC3339), "otlp", agentID, body); err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]any{"partialSuccess": map[string]any{}}) // ExportTraceServiceResponse
}

func (s *Server) listTraces(w http.ResponseWriter, r *http.Request, p *Principal) error {
	out := []TraceImport{}
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		rows, _ := tx.Query(r.Context(), `SELECT id::text, name, source, agent_id::text, spans, jsonb_array_length(sessions), flags, created_by, created_at
			FROM trace_imports ORDER BY created_at DESC LIMIT 200`)
		var err error
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (t TraceImport, err error) {
			var n int
			err = row.Scan(&t.ID, &t.Name, &t.Source, &t.AgentID, &t.Spans, &n, &t.Flags, &t.CreatedBy, &t.CreatedAt)
			t.SessionCount = &n
			return t, err
		})
		return err
	})
	if err != nil {
		return err
	}
	if out == nil {
		out = []TraceImport{}
	}
	return writeJSON(w, http.StatusOK, out)
}

func loadTrace(ctx context.Context, tx pgx.Tx, id string) (*TraceImport, error) {
	var t TraceImport
	err := tx.QueryRow(ctx, `SELECT id::text, name, source, agent_id::text, spans, sessions, flags, created_by, created_at FROM trace_imports WHERE id::text=$1`, id).
		Scan(&t.ID, &t.Name, &t.Source, &t.AgentID, &t.Spans, &t.Sessions, &t.Flags, &t.CreatedBy, &t.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNotFound
	}
	return &t, err
}

func (s *Server) getTrace(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var t *TraceImport
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) (err error) {
		t, err = loadTrace(r.Context(), tx, r.PathValue("id"))
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, t)
}

// replayTrace turns one session of an import into a scenario draft (regression test); it awaits approval as usual.
func (s *Server) replayTrace(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var out map[string]any
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		t, err := loadTrace(r.Context(), tx, r.PathValue("id"))
		if err != nil {
			return err
		}
		var sess *otelgenai.Session
		for i := range t.Sessions {
			if t.Sessions[i].ID == r.PathValue("session") {
				sess = &t.Sessions[i]
			}
		}
		if sess == nil {
			return errNotFound
		}
		var rnd [4]byte
		_, _ = rand.Read(rnd[:])
		sid := "HF-TRACE-" + strings.ToUpper(strings.ReplaceAll(t.ID, "-", "")[:8]+"-"+hex.EncodeToString(rnd[:]))
		yml, rules, err := otelgenai.Replay(sess, sid)
		if err != nil {
			return errf(http.StatusBadRequest, "%s", err.Error())
		}
		id, err := insertDraft(r.Context(), tx, p.OrgID, t.AgentID, "trace", "Replay of session "+sess.ID+" ("+t.Name+")", yml, rules, p.Email)
		if err != nil {
			return err
		}
		out = map[string]any{"draft_id": id, "scenario_id": sid, "yaml": yml}
		return audit(r.Context(), tx, p.OrgID, p.Email, "traces.replay", "trace/"+t.ID, map[string]any{"session": truncate(sess.ID, 200), "draft_id": id})
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusCreated, out)
}
