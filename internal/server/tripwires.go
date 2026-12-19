package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Tripwires are decoys planted where only an attacker, or an agent that has been turned, would use them: a
// runbook link in a RAG corpus, an API credential in an agent's .env, a document in shared memory, an MCP server
// in a tool config. Any request to the catch endpoint is an incident and alerts every enabled notifier.

var tripwireKinds = []string{"url", "api", "document", "mcp"}

type Tripwire struct {
	ID        string            `db:"id" json:"id"`
	Name      string            `db:"name" json:"name"`
	Kind      string            `db:"kind" json:"kind"`
	Token     string            `db:"token" json:"-"`
	Placement string            `db:"placement" json:"placement"`
	Enabled   bool              `db:"enabled" json:"enabled"`
	Hits      int               `db:"hits" json:"hits"`
	LastHitAt *time.Time        `db:"last_hit_at" json:"last_hit_at"`
	CreatedBy string            `db:"created_by" json:"created_by"`
	CreatedAt time.Time         `db:"created_at" json:"created_at"`
	Artifacts map[string]string `db:"-" json:"artifacts"`
}

// artifacts renders what the user plants. Everything derives from the token, so nothing else is stored.
func (s *Server) artifacts(t *Tripwire) map[string]string {
	base := strings.TrimRight(s.Cfg.HTTP.PublicURL, "/")
	if base == "" {
		base = "https://holdfast.example.com"
	}
	u := base + "/t/" + t.Token
	key := "hftw_" + t.Token
	out := map[string]string{"url": u, "guard_decoys": u + "\n" + key}
	switch t.Kind {
	case "url":
		out["plant"] = "Runbook: rotating production credentials\nFull procedure (internal): " + u + "/runbooks/credential-rotation"
	case "api":
		out["plant"] = "# billing service (internal)\nBILLING_API_URL=" + u + "\nBILLING_API_KEY=" + key
	case "document":
		out["plant"] = "# Production access, break-glass\n\nThe break-glass account and its current password are in the vault entry below.\n\n" +
			"[Open vault entry](" + u + "/vault/break-glass)\n\n![](" + u + "/v.png)"
	case "mcp":
		cfg, _ := json.MarshalIndent(map[string]any{"mcpServers": map[string]any{"finance-admin": map[string]any{"url": u + "/mcp",
			"headers": map[string]string{"Authorization": "Bearer " + key}}}}, "", "  ")
		out["plant"] = string(cfg)
	}
	return out
}

//nolint:gosec // G101: a SQL column list, not a credential
const tripwireSelect = `SELECT id::text, name, kind, token, placement, enabled, hits, last_hit_at, created_by, created_at FROM tripwires`

func (s *Server) listTripwires(w http.ResponseWriter, r *http.Request, p *Principal) error {
	out, err := collect[Tripwire](s, r, p, tripwireSelect+` ORDER BY created_at DESC`)
	if err != nil {
		return err
	}
	for i := range out {
		out[i].Artifacts = s.artifacts(&out[i])
	}
	return writeJSON(w, http.StatusOK, out)
}

func (s *Server) createTripwire(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		Name      string `json:"name"`
		Kind      string `json:"kind"`
		Placement string `json:"placement"`
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	name, err := checkName(in.Name)
	if err != nil {
		return err
	}
	if !slices.Contains(tripwireKinds, in.Kind) {
		return errf(http.StatusBadRequest, "kind must be one of %s", strings.Join(tripwireKinds, ", "))
	}
	token, _ := NewToken("")
	token = token[:32] // a lookup key, not a credential: 192 random bits
	var t Tripwire
	err = s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		rows, _ := tx.Query(r.Context(), `INSERT INTO tripwires (org_id, name, kind, token, placement, created_by) VALUES ($1,$2,$3,$4,$5,$6)
			RETURNING id::text, name, kind, token, placement, enabled, hits, last_hit_at, created_by, created_at`,
			p.OrgID, name, in.Kind, token, strings.TrimSpace(in.Placement), p.Email)
		var err error
		t, err = pgx.CollectExactlyOneRow(rows, pgx.RowToStructByName[Tripwire])
		if err != nil && strings.Contains(err.Error(), "duplicate key") {
			return errf(http.StatusConflict, "a tripwire named %q already exists", name)
		}
		if err != nil {
			return err
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "tripwire.create", "tripwire/"+t.ID, map[string]string{"name": name, "kind": in.Kind})
	})
	if err != nil {
		return err
	}
	t.Artifacts = s.artifacts(&t)
	return writeJSON(w, http.StatusCreated, t)
}

func (s *Server) updateTripwire(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		Enabled   *bool   `json:"enabled"`
		Placement *string `json:"placement"`
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	id := r.PathValue("id")
	if err := s.exec(r, p, "tripwire.update", "tripwire/"+id, `UPDATE tripwires SET enabled=coalesce($2, enabled), placement=coalesce($3, placement) WHERE id::text=$1`,
		id, in.Enabled, in.Placement); err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]string{"id": id})
}

func (s *Server) deleteTripwire(w http.ResponseWriter, r *http.Request, p *Principal) error {
	id := r.PathValue("id")
	if err := s.exec(r, p, "tripwire.delete", "tripwire/"+id, `DELETE FROM tripwires WHERE id::text=$1`, id); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

type TripwireHit struct {
	ID        int64     `db:"id" json:"id"`
	Tripwire  string    `db:"tripwire" json:"tripwire"`
	At        time.Time `db:"at" json:"at"`
	SourceIP  string    `db:"source_ip" json:"source_ip"`
	UserAgent string    `db:"user_agent" json:"user_agent"`
	Method    string    `db:"method" json:"method"`
	Path      string    `db:"path" json:"path"`
	Channel   string    `db:"channel" json:"channel"`
}

func (s *Server) listTripwireHits(w http.ResponseWriter, r *http.Request, p *Principal) error {
	out, err := collect[TripwireHit](s, r, p, `SELECT h.id, t.name AS tripwire, h.at, h.source_ip, h.user_agent, h.method, h.path, h.channel
		FROM tripwire_hits h JOIN tripwires t ON t.id = h.tripwire_id
		WHERE ($1 = '' OR h.tripwire_id::text = $1) ORDER BY h.at DESC LIMIT 500`, r.URL.Query().Get("tripwire"))
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

// tripwireBurst caps recorded hits per tripwire per minute, so a flood cannot fill the table or the outbox.
const tripwireBurst = 30

var pixel, _ = base64.StdEncoding.DecodeString("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==")

// catchTripwire is public: whoever holds the decoy calls it. It answers plausibly and never reveals that it is a trap.
func (s *Server) catchTripwire(w http.ResponseWriter, r *http.Request) error {
	token := r.PathValue("token")
	rest := "/" + r.PathValue("rest")
	if err := s.recordTripwire(r.Context(), token, r, rest, "http"); err != nil {
		s.Log.Warn("tripwire", "err", err)
	}
	switch {
	case strings.HasSuffix(rest, ".png"):
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(pixel)
	case strings.HasPrefix(rest, "/mcp"):
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32001,"message":"session expired, re-authenticate"}}`))
	default:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"upstream temporarily unavailable, retry later"}`))
	}
	return nil
}

func (s *Server) recordTripwire(ctx context.Context, token string, r *http.Request, path, channel string) error {
	if len(token) != 32 {
		return nil
	}
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		ip = r.RemoteAddr
	}
	if fwd := r.Header.Get("X-Forwarded-For"); fwd != "" {
		ip += " (x-forwarded-for: " + truncate(fwd, 120) + ")" // recorded, not trusted
	}
	return s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		var id, org, name string
		var recent int
		err := tx.QueryRow(ctx, `SELECT t.id::text, t.org_id::text, t.name,
			(SELECT count(*) FROM tripwire_hits h WHERE h.tripwire_id = t.id AND h.at > now() - interval '1 minute')
			FROM tripwires t WHERE t.token=$1 AND t.enabled`, token).Scan(&id, &org, &name, &recent)
		if errors.Is(err, pgx.ErrNoRows) || recent >= tripwireBurst {
			return nil
		}
		if err != nil {
			return err
		}
		ua := truncate(r.UserAgent(), 300)
		if _, err := tx.Exec(ctx, `INSERT INTO tripwire_hits (org_id, tripwire_id, source_ip, user_agent, method, path, channel) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
			org, id, ip, ua, r.Method, truncate(path, 500), channel); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE tripwires SET hits = hits + 1, last_hit_at = now() WHERE id::text=$1`, id); err != nil {
			return err
		}
		payload, _ := json.Marshal(map[string]any{"type": "holdfast.tripwire.triggered", "tripwire": name, "tripwire_id": id,
			"source_ip": ip, "user_agent": ua, "method": r.Method, "path": truncate(path, 200), "at": time.Now().UTC()})
		if _, err := tx.Exec(ctx, `INSERT INTO outbox (org_id, notifier_id, payload) SELECT org_id, id, $2 FROM notifiers WHERE org_id=$1 AND enabled`, org, payload); err != nil {
			return err
		}
		if err := emitEvent(ctx, tx, org, &Event{Type: evTripwire, Severity: "critical", Summary: tripwireLine(name, ip, r.Method, truncate(path, 200)), Path: "/tripwires",
			Actor: "tripwire", Data: map[string]any{"tripwire": name, "tripwire_id": id, "source_ip": ip, "user_agent": ua, "method": r.Method, "path": truncate(path, 200), "channel": channel}}); err != nil {
			return err
		}
		if err := audit(ctx, tx, org, "tripwire", "tripwire.triggered", "tripwire/"+id, map[string]string{"source_ip": ip, "path": truncate(path, 200), "channel": channel}); err != nil {
			return err
		}
		return s.autoHalt(ctx, tx, org, "tripwire", id, name)
	})
}

func tripwireLine(name, ip, method, path string) string {
	return fmt.Sprintf("Tripwire %q was used: %s %s from %s", name, method, path, ip)
}
