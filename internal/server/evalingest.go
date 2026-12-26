package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/pkg/evals"
	"github.com/Karthik-099/holdfast/pkg/ingestmap"
)

// Production ingest: HMAC-signed finished calls are mapped, PII-redacted before storage, then scored.

const (
	ingestMaxBody   = 1 << 20
	ingestWindow    = 5 * time.Minute
	ingestPerMinute = 600                    // calls per source per minute, shared by every replica (rate_counters)
	ingestSigHeader = "X-Holdfast-Signature" // "t=<unix seconds>,v1=<hex HMAC-SHA256 of "<t>.<body>">"
)

// evalSource is an ingest source as the API shows it; the secret only on create and rotate.
type evalSource struct {
	ID           string     `json:"id"`
	Name         string     `json:"name"`
	Vendor       string     `json:"vendor"`
	Mapping      string     `json:"mapping,omitempty"`
	Metrics      []string   `json:"metrics"`
	AgentID      string     `json:"agent_id,omitempty"`
	IngestURL    string     `json:"ingest_url"`
	Secret       string     `json:"secret,omitempty"`
	CreatedBy    string     `json:"created_by"`
	CreatedAt    time.Time  `json:"created_at"`
	LastIngestAt *time.Time `json:"last_ingest_at"`
}

type evalSourceIn struct {
	Name    *string   `json:"name"`
	Vendor  *string   `json:"vendor"`
	Mapping *string   `json:"mapping"`
	Metrics *[]string `json:"metrics"`
	AgentID *string   `json:"agent_id"`
}

// sourceMapping resolves a source's mapping: a shipped vendor, or the custom YAML.
func sourceMapping(vendor, mapping string) (*ingestmap.Mapping, error) {
	if vendor == "custom" {
		return ingestmap.Parse([]byte(mapping))
	}
	if mapping != "" {
		return nil, errors.New("mapping is only for vendor custom")
	}
	return ingestmap.Builtin(vendor)
}

func (in *evalSourceIn) check() error {
	if in.Name != nil && (len(*in.Name) < 1 || len(*in.Name) > 100) {
		return errf(http.StatusBadRequest, "name must be 1-100 characters")
	}
	if in.AgentID != nil && len(*in.AgentID) > 200 {
		return errf(http.StatusBadRequest, "agent_id is at most 200 characters")
	}
	if in.Metrics != nil {
		if len(*in.Metrics) > 50 {
			return errf(http.StatusBadRequest, "at most 50 metrics")
		}
		if _, err := evals.ParseSpecs(*in.Metrics); err != nil {
			return errf(http.StatusBadRequest, "metrics: %v", err)
		}
	}
	return nil
}

func (s *Server) sourceURL(id string) string {
	return strings.TrimSuffix(s.Cfg.HTTP.PublicURL, "/") + "/api/v1/eval/ingest/" + id
}

func (s *Server) newSourceSecret(id string) (string, []byte, error) {
	if s.box == nil {
		return "", nil, errf(http.StatusConflict, "set secrets.encryption_key to store ingest secrets")
	}
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	secret := "hfs_" + base64.RawURLEncoding.EncodeToString(b)
	sealed, err := s.box.Seal([]byte(secret), []byte("evalsource:"+id))
	return secret, sealed, err
}

func (s *Server) listEvalSources(w http.ResponseWriter, r *http.Request, p *Principal) error {
	out := []evalSource{}
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), `SELECT id::text, name, vendor, mapping, metrics, agent_id, created_by, created_at, last_ingest_at FROM eval_sources ORDER BY name`)
		if err != nil {
			return err
		}
		var v evalSource
		_, err = pgx.ForEachRow(rows, []any{&v.ID, &v.Name, &v.Vendor, &v.Mapping, &v.Metrics, &v.AgentID, &v.CreatedBy, &v.CreatedAt, &v.LastIngestAt}, func() error {
			v.IngestURL = s.sourceURL(v.ID)
			out = append(out, v)
			v = evalSource{}
			return nil
		})
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

func (s *Server) createEvalSource(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in evalSourceIn
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	if in.Name == nil || in.Vendor == nil {
		return errf(http.StatusBadRequest, "name and vendor are required")
	}
	if err := in.check(); err != nil {
		return err
	}
	if _, err := sourceMapping(*in.Vendor, deref(in.Mapping, "")); err != nil {
		return errf(http.StatusBadRequest, "mapping: %v", err)
	}
	metrics := []string{}
	if in.Metrics != nil {
		metrics = *in.Metrics
	}
	out := evalSource{Name: *in.Name, Vendor: *in.Vendor, Mapping: deref(in.Mapping, ""), Metrics: metrics, AgentID: deref(in.AgentID, ""), CreatedBy: p.Email}
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(r.Context(), `SELECT gen_random_uuid()::text, now()`).Scan(&out.ID, &out.CreatedAt); err != nil {
			return err
		}
		var sealed []byte
		var err error
		if out.Secret, sealed, err = s.newSourceSecret(out.ID); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `INSERT INTO eval_sources (id, org_id, name, vendor, mapping, metrics, agent_id, secret, created_by, created_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, out.ID, p.OrgID, out.Name, out.Vendor, out.Mapping, out.Metrics, out.AgentID, sealed, p.Email, out.CreatedAt); err != nil {
			if pgCode(err) == "23505" {
				return errf(http.StatusConflict, "a source named %q exists", out.Name)
			}
			return err
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "eval.source.create", "eval_source/"+out.ID, map[string]any{"name": out.Name, "vendor": out.Vendor})
	})
	if err != nil {
		return err
	}
	out.IngestURL = s.sourceURL(out.ID)
	return writeJSON(w, http.StatusCreated, out)
}

func (s *Server) updateEvalSource(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in evalSourceIn
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	if err := in.check(); err != nil {
		return err
	}
	id := r.PathValue("id")
	return s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		var vendor, mapping string
		if err := tx.QueryRow(r.Context(), `SELECT vendor, mapping FROM eval_sources WHERE id::text=$1 FOR UPDATE`, id).Scan(&vendor, &mapping); err != nil {
			return err
		}
		vendor, mapping = deref(in.Vendor, vendor), deref(in.Mapping, mapping)
		if in.Vendor != nil && *in.Vendor != "custom" && in.Mapping == nil {
			mapping = ""
		}
		if _, err := sourceMapping(vendor, mapping); err != nil {
			return errf(http.StatusBadRequest, "mapping: %v", err)
		}
		if _, err := tx.Exec(r.Context(), `UPDATE eval_sources SET name=coalesce($2,name), vendor=$3, mapping=$4, metrics=coalesce($5,metrics),
			agent_id=coalesce($6,agent_id), updated_at=now() WHERE id::text=$1`, id, in.Name, vendor, mapping, in.Metrics, in.AgentID); err != nil {
			if pgCode(err) == "23505" {
				return errf(http.StatusConflict, "a source with that name exists")
			}
			return err
		}
		if err := audit(r.Context(), tx, p.OrgID, p.Email, "eval.source.update", "eval_source/"+id, map[string]any{"vendor": vendor}); err != nil {
			return err
		}
		w.WriteHeader(http.StatusNoContent)
		return nil
	})
}

func (s *Server) deleteEvalSource(w http.ResponseWriter, r *http.Request, p *Principal) error {
	id := r.PathValue("id")
	if err := s.exec(r, p, "eval.source.delete", "eval_source/"+id, `DELETE FROM eval_sources WHERE id::text=$1`, id); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) rotateEvalSource(w http.ResponseWriter, r *http.Request, p *Principal) error {
	id := r.PathValue("id")
	secret, sealed, err := s.newSourceSecret(id)
	if err != nil {
		return err
	}
	if err := s.exec(r, p, "eval.source.rotate", "eval_source/"+id, `UPDATE eval_sources SET secret=$2, updated_at=now() WHERE id::text=$1`, id, sealed); err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]string{"secret": secret, "ingest_url": s.sourceURL(id)})
}

// ingestSignatureOK checks "t=<unix>,v1=<hex>" against HMAC-SHA256(secret, "<t>.<body>") within the replay window.
func ingestSignatureOK(header string, secret, body []byte, now time.Time) bool {
	var ts, sig string
	for part := range strings.SplitSeq(header, ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(part), "=")
		switch k {
		case "t":
			ts = v
		case "v1":
			sig = v
		}
	}
	t, err := strconv.ParseInt(ts, 10, 64)
	got, herr := hex.DecodeString(sig)
	if err != nil || herr != nil {
		return false
	}
	if d := now.Sub(time.Unix(t, 0)); d > ingestWindow || d < -ingestWindow {
		return false
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(ts + "."))
	mac.Write(body)
	return hmac.Equal(got, mac.Sum(nil))
}

// ingestSign returns the signature header value for body (for clients and tests).
func ingestSign(secret, body []byte, t time.Time) string {
	ts := strconv.FormatInt(t.Unix(), 10)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(ts + "."))
	mac.Write(body)
	return "t=" + ts + ",v1=" + hex.EncodeToString(mac.Sum(nil))
}

func (s *Server) evalIngest(w http.ResponseWriter, r *http.Request) error {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, ingestMaxBody))
	if err != nil {
		return errf(http.StatusRequestEntityTooLarge, "body larger than %d bytes", ingestMaxBody)
	}
	id := r.PathValue("source")
	if !uuidRE.MatchString(id) {
		return errf(http.StatusUnauthorized, "invalid signature")
	}
	var org, vendor, mapping, agentID string
	var metrics []string
	var sealed []byte
	err = s.DB.AsSystem(r.Context(), func(tx pgx.Tx) error {
		return tx.QueryRow(r.Context(), `SELECT org_id::text, vendor, mapping, metrics, agent_id, secret FROM eval_sources WHERE id::text=$1`, id).
			Scan(&org, &vendor, &mapping, &metrics, &agentID, &sealed)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return errf(http.StatusUnauthorized, "invalid signature") // an unknown source looks like a bad signature
	}
	if err != nil {
		return err
	}
	if s.box == nil {
		return errf(http.StatusServiceUnavailable, "ingest secrets cannot be read")
	}
	secret, err := s.box.Open(sealed, []byte("evalsource:"+id))
	if err != nil {
		return err
	}
	sig := r.Header.Get(ingestSigHeader)
	if !ingestSignatureOK(sig, secret, body, time.Now()) {
		return errf(http.StatusUnauthorized, "invalid signature")
	}
	if err := s.requireFeature(r.Context(), org, "eval.ingest"); err != nil {
		return err
	}
	if ok, err := newLimiter(s.DB, "eval-ingest", ingestPerMinute, time.Minute).allow(r.Context(), id); err != nil {
		return err
	} else if !ok {
		return errf(http.StatusTooManyRequests, "too many calls for this source, try again in a minute")
	}
	if first, err := s.firstSeen(r.Context(), "evalingest:"+id+":"+sig, 2*ingestWindow); err != nil {
		return err
	} else if !first {
		return errf(http.StatusConflict, "signature already used")
	}
	stored, err := s.ingestCall(r.Context(), org, id, vendor, mapping, agentID, metrics, body)
	if err != nil {
		return err
	}
	if stored == "" {
		return writeJSON(w, http.StatusOK, map[string]string{"status": "duplicate"})
	}
	return writeJSON(w, http.StatusAccepted, map[string]string{"id": stored})
}

// ingestCall maps, redacts (in storeConversation), scores and stores one call; "" means the call was already stored.
func (s *Server) ingestCall(ctx context.Context, org, sourceID, vendor, mapping, agentID string, metrics []string, body []byte) (string, error) {
	m, err := sourceMapping(vendor, mapping)
	if err != nil {
		return "", errf(http.StatusUnprocessableEntity, "source mapping: %v", err)
	}
	c, err := m.Apply(body)
	if err != nil {
		return "", errf(http.StatusUnprocessableEntity, "payload: %v", err)
	}
	c.AgentID = cmpOr(c.AgentID, agentID)
	redactConversation(c) // before a judge or any metric sees the text
	specs, err := evals.ParseSpecs(metrics)
	if err != nil {
		return "", errf(http.StatusUnprocessableEntity, "source metrics: %v", err)
	}
	// shortcut: no judge on ingest yet, so judge:* metrics are undecided; wire a configured jury when one exists.
	c.Metrics = evals.Evaluate(ctx, c, specs, nil)
	var id string
	err = s.DB.InOrg(ctx, org, func(tx pgx.Tx) error {
		var err error
		if id, err = s.storeConversation(ctx, tx, org, "", sourceID, c, nil); err != nil || id == "" {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE eval_sources SET last_ingest_at=now() WHERE id::text=$1`, sourceID)
		return err
	})
	if err == nil && id != "" {
		mEvalIngested.Inc(vendor)
		if p, und := evals.Outcome(c); und {
			mEvalUndecided.Inc("prod")
		} else {
			mEvalConvs.Inc("prod", strconv.FormatBool(p))
		}
	}
	return id, err
}
