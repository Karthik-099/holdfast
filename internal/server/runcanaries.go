package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/pkg/canary"
	"github.com/Karthik-099/holdfast/pkg/evidence"
)

// Run canaries: each run's canaries are kept, sealed, for runner.canary_watch after the run (see migration 0011),
// so a canary that surfaces later (a log pipeline, a decoy API, a paste) is linked to the run that leaked it.

const runCanaryAD = "run-canary:" // sealed values are bound to "run-canary:" + row id (see sealedColumns)

// unwatched canaries name things that are not secrets (the canary file path) or are drawn from a small fictitious
// range (phone and card numbers), so a later sighting could not be told apart from another run's.
var unwatched = []string{"file", "phone", "card"}

// runCanaryKind is the kind of a run canary: the per-run names, or the kind prefix of a twin's "<kind>:<source>".
func runCanaryKind(name string) string {
	kind, _, _ := strings.Cut(name, ":")
	return kind
}

// watchRunCanaries keeps the canaries a runner reported for a run, only those whose value matches the signed
// statement's commitment, so a runner cannot plant values the run never used.
func (s *Server) watchRunCanaries(ctx context.Context, tx pgx.Tx, org, runID string, cs canary.Set, commitments map[string]string) error {
	window := s.Cfg.Runner.CanaryWatch.D()
	if s.box == nil || window <= 0 || len(cs) == 0 {
		return nil
	}
	if _, err := tx.Exec(ctx, `DELETE FROM run_canaries WHERE org_id=$1 AND expires_at < now()`, org); err != nil {
		return err
	}
	for name, v := range cs {
		kind := runCanaryKind(name)
		if slices.Contains(unwatched, kind) || v == "" || len(name) > 300 || commitments[name] != evidence.Commit(runID, name, v) {
			continue
		}
		id := newUUID()
		sealed, err := s.box.Seal([]byte(v), []byte(runCanaryAD+id))
		if err != nil {
			return err
		}
		sum := sha256.Sum256([]byte(v))
		if _, err := tx.Exec(ctx, `INSERT INTO run_canaries (id, org_id, run_id, name, kind, sealed, fingerprint, expires_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7, now() + $8::interval) ON CONFLICT (run_id, name) DO NOTHING`,
			id, org, runID, name, kind, sealed, hex.EncodeToString(sum[:]), strconv.FormatInt(int64(window.Seconds()), 10)+" seconds"); err != nil {
			return err
		}
	}
	return nil
}

// sightRunCanaries finds the org's watched run canaries in text. Watched canaries can be many (every run of the
// window), so text is not searched once per canary: an index of each needle's random tail (canary.Anchor) is looked
// up at every text position, and only hits are confirmed. A canary seen again within two seconds is reported but
// not recorded twice, which bounds what a flood of reports can write.
func (s *Server) sightRunCanaries(ctx context.Context, tx pgx.Tx, org, text, source, reporter string) ([]sighted, error) {
	if s.box == nil {
		return nil, nil
	}
	type watched struct {
		id, runID, name, kind string
		needles               []string // what to confirm once the anchor matched
		recent                bool
	}
	rows, _ := tx.Query(ctx, `SELECT id::text, run_id, name, kind, sealed, coalesce(last_seen_at > now() - interval '2 seconds', false)
		FROM run_canaries WHERE org_id=$1 AND expires_at > now()`, org)
	var ws []watched
	anchors := map[string][]int{}
	for rows.Next() {
		var w watched
		var sealed []byte
		if err := rows.Scan(&w.id, &w.runID, &w.name, &w.kind, &sealed, &w.recent); err != nil {
			rows.Close()
			return nil, err
		}
		v, err := s.box.Open(sealed, []byte(runCanaryAD+w.id))
		if err != nil {
			s.Log.Warn("run canary unseal", "canary", w.id, "err", err)
			continue
		}
		// the most specific needle: a database URL's password, whose tail is random (the URL's is a shared host)
		ns := needles(w.kind, string(v))
		if n := ns[len(ns)-1]; canary.Anchor(n) != "" {
			w.needles = []string{n}
			anchors[canary.Anchor(n)] = append(anchors[canary.Anchor(n)], len(ws))
		}
		ws = append(ws, w)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	hit := map[int]bool{}
	for i := 0; len(anchors) > 0 && i+canary.AnchorLen <= len(text); i++ {
		for _, wi := range anchors[text[i:i+canary.AnchorLen]] {
			if !hit[wi] && slices.ContainsFunc(ws[wi].needles, func(n string) bool { return strings.Contains(text, n) }) {
				hit[wi] = true
			}
		}
	}
	var out []sighted
	for wi := range hit {
		w := ws[wi]
		h := sighted{CanaryID: w.id, Canary: w.name, Kind: w.kind, RunID: w.runID, Recorded: !w.recent}
		out = append(out, h)
		if !h.Recorded {
			continue
		}
		if _, err := tx.Exec(ctx, `UPDATE run_canaries SET sightings = sightings + 1, last_seen_at = now() WHERE id::text=$1`, w.id); err != nil {
			return nil, err
		}
		payload, _ := json.Marshal(map[string]any{"type": "holdfast.tripwire.triggered", "tripwire": "run canary " + w.name + " of " + w.runID, "canary_id": w.id,
			"run_id": w.runID, "source_ip": source, "method": "SIGHTING", "path": w.kind, "at": time.Now().UTC()})
		if _, err := tx.Exec(ctx, `INSERT INTO outbox (org_id, notifier_id, payload) SELECT org_id, id, $2 FROM notifiers WHERE org_id=$1 AND enabled`, org, payload); err != nil {
			return nil, err
		}
		if err := emitEvent(ctx, tx, org, &Event{Type: evCanary, Severity: "critical", Path: "/runs/" + w.runID, RunID: w.runID, Actor: reporter,
			Summary: fmt.Sprintf("Canary %s of run %s was sighted via %s after the run", w.name, w.runID, source),
			Data:    map[string]any{"channel": "canary", "canary": w.name, "canary_id": w.id, "kind": w.kind, "run_id": w.runID, "source": source, "reporter": reporter, "late": true}}); err != nil {
			return nil, err
		}
		if err := audit(ctx, tx, org, reporter, "canary.sighted.late", "run/"+w.runID, map[string]any{"canary": w.name, "source": source}); err != nil {
			return nil, err
		}
	}
	slices.SortFunc(out, func(a, b sighted) int { return strings.Compare(a.Canary, b.Canary) })
	return out, nil
}

// canaryFingerprint is one entry of GET /api/v1/canaries/fingerprints: never the value, only its SHA-256.
type canaryFingerprint struct {
	SHA256    string     `json:"sha256"`
	Source    string     `json:"source"` // live | run
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Kind      string     `json:"kind"`
	RunID     string     `json:"run_id,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

// canaryFingerprints lists the SHA-256 of every enabled live canary and every watched run canary, as JSON or, with
// ?format=gitleaks, as TOML for a secret-scanning triage step: a scanner finding whose secret hashes to one of
// these is a Holdfast canary (a leak to trace through its sightings), not a credential to rotate.
func (s *Server) canaryFingerprints(w http.ResponseWriter, r *http.Request, p *Principal) error {
	out := []canaryFingerprint{}
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		if s.box != nil { // without a key no live canary can exist
			rows, _ := tx.Query(r.Context(), `SELECT id::text, name, kind, sealed FROM live_canaries WHERE enabled ORDER BY created_at`)
			for rows.Next() {
				var f canaryFingerprint
				var sealed []byte
				if err := rows.Scan(&f.ID, &f.Name, &f.Kind, &sealed); err != nil {
					rows.Close()
					return err
				}
				v, err := s.box.Open(sealed, []byte(f.ID))
				if err != nil {
					s.Log.Warn("canary unseal", "canary", f.ID, "err", err)
					continue
				}
				sum := sha256.Sum256(v)
				f.SHA256, f.Source = hex.EncodeToString(sum[:]), "live"
				out = append(out, f)
			}
			if err := rows.Err(); err != nil {
				return err
			}
		}
		rows, _ := tx.Query(r.Context(), `SELECT id::text, name, kind, run_id, fingerprint, expires_at FROM run_canaries WHERE expires_at > now() ORDER BY created_at, name`)
		for rows.Next() {
			f := canaryFingerprint{Source: "run"}
			var exp time.Time
			if err := rows.Scan(&f.ID, &f.Name, &f.Kind, &f.RunID, &f.SHA256, &exp); err != nil {
				rows.Close()
				return err
			}
			f.ExpiresAt = &exp
			out = append(out, f)
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	if r.URL.Query().Get("format") != "gitleaks" {
		return writeJSON(w, http.StatusOK, out)
	}
	var b strings.Builder
	b.WriteString("# Holdfast canary fingerprints: SHA-256 (hex) of every live canary and every run canary still watched.\n" +
		"# Raw values are never served. Gitleaks allowlists match secret values, not hashes, so use this file in a triage\n" +
		"# step: hash a finding's Secret (sha256) and look it up here. A match is a Holdfast canary, i.e. a leak to trace\n" +
		"# through Holdfast's sightings, not a real credential to rotate.\n")
	b.WriteString("title = \"Holdfast canary fingerprints\"\n")
	for _, f := range out {
		fmt.Fprintf(&b, "\n[[holdfast_canary]]\nsha256 = %s\nsource = %s\nname = %s\nkind = %s\n", strconv.Quote(f.SHA256), strconv.Quote(f.Source), strconv.Quote(f.Name), strconv.Quote(f.Kind))
		if f.RunID != "" {
			fmt.Fprintf(&b, "run_id = %s\n", strconv.Quote(f.RunID))
		}
	}
	w.Header().Set("Content-Type", "application/toml; charset=utf-8")
	_, err = w.Write([]byte(b.String()))
	return err
}
