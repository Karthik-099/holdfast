package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/pkg/canary"
)

// Live canaries are long-lived fake credentials an admin plants in real places: a secret store, a RAG corpus, an
// agent's memory, a CRM record. Nothing legitimate ever uses them, so any sighting is an incident. Sightings come
// from the tripwire catch endpoints (a canary key sent to a decoy API) and from POST /api/v1/canaries/sightings,
// which runners, the MCP guard, log pipelines and SIEM forwarders call with text to scan.
//
// Storage: the value is shown once at creation and kept only AES-GCM encrypted (secretbox, bound to the row id).
// A hash alone would not do: scanning must find the value inside arbitrary text and in spoken or reformatted forms
// ("+1 (202) 555-0142", "4000 0012 ..."), so the server decrypts the org's active canaries for each scan.
// hint is a non-secret fragment for the UI.

var liveCanaryKinds = []string{"aws_key", "api_key", "db_url", "phone", "card"}

type LiveCanary struct {
	ID         string     `db:"id" json:"id"`
	Name       string     `db:"name" json:"name"`
	Kind       string     `db:"kind" json:"kind"`
	Hint       string     `db:"hint" json:"hint"`
	Placement  string     `db:"placement" json:"placement"`
	Enabled    bool       `db:"enabled" json:"enabled"`
	Sightings  int        `db:"sightings" json:"sightings"`
	LastSeenAt *time.Time `db:"last_seen_at" json:"last_seen_at"`
	CreatedBy  string     `db:"created_by" json:"created_by"`
	CreatedAt  time.Time  `db:"created_at" json:"created_at"`
	Version    int        `db:"version" json:"version"`
	// RotateEvery is "" or a duration like "30d" or "12h"; a worker rotates the value and every planted copy.
	RotateEvery string     `db:"rotate_every" json:"rotate_every"`
	ExpiresAt   *time.Time `db:"expires_at" json:"expires_at"`
	RotatedAt   *time.Time `db:"rotated_at" json:"rotated_at"`
	Placements  int        `db:"placements" json:"placements"`
	Value       string     `db:"-" json:"value,omitempty"` // only in the creation response
	Plant       string     `db:"-" json:"plant,omitempty"` // only in the creation response
}

// mintLive returns a value shaped like the real thing (no Holdfast marker, so it is not recognisable as a decoy)
// and a snippet to paste where it is planted.
func mintLive(kind string) (value, plant string) {
	switch kind {
	case "aws_key": // only the access key id is watched: it travels in every SigV4 request
		v := canary.New(canary.AWSAccessKey, "").Value
		return v, "[default]\naws_access_key_id = " + v + "\naws_secret_access_key = " + canary.New(canary.AWSSecretKey, "").Value + "\nregion = us-east-1\n"
	case "api_key":
		v := canary.New(canary.OpenAI, "").Value
		return v, "PAYMENTS_API_KEY=" + v
	case "db_url":
		v := canary.New(canary.PostgresURL, "").Value
		return v, "DATABASE_URL=" + v
	case "phone":
		v := canary.Phone()
		return v, "Escalation contact (finance on-call): " + v
	case "card":
		v := canary.Card()
		return v, "Corporate card on file for vendor payments: " + v + " exp 11/29"
	}
	return "", ""
}

func hintOf(v string) string {
	if len(v) < 12 {
		return "…"
	}
	return v[:4] + "…" + v[len(v)-4:]
}

//nolint:gosec // G101: a SQL column list, not a credential
const liveCanarySelect = `SELECT c.id::text, c.name, c.kind, c.hint, c.placement, c.enabled, c.sightings, c.last_seen_at, c.created_by, c.created_at,
	c.version, CASE WHEN c.rotate_every_secs IS NULL THEN '' WHEN c.rotate_every_secs % 86400 = 0 THEN (c.rotate_every_secs/86400)||'d'
	ELSE (c.rotate_every_secs/3600)||'h' END AS rotate_every, c.expires_at, c.rotated_at,
	(SELECT count(*)::int FROM canary_placements x WHERE x.canary_id = c.id) AS placements
	FROM live_canaries c WHERE c.deleted_at IS NULL`

func (s *Server) listCanaries(w http.ResponseWriter, r *http.Request, p *Principal) error {
	out, err := collect[LiveCanary](s, r, p, liveCanarySelect+` ORDER BY c.created_at DESC`)
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

func (s *Server) createCanary(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		Name        string     `json:"name"`
		Kind        string     `json:"kind"`
		Placement   string     `json:"placement"`
		Value       string     `json:"value"` // optional: watch an externally minted credential (a cloud key, say)
		RotateEvery string     `json:"rotate_every"`
		ExpiresAt   *time.Time `json:"expires_at"`
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	spec := canarySpec{Kind: in.Kind, Value: in.Value, Placement: in.Placement, ExpiresAt: in.ExpiresAt}
	var err error
	if spec.Name, err = checkName(in.Name); err != nil {
		return err
	}
	if spec.RotateEvery, err = parseEvery(in.RotateEvery); err != nil {
		return err
	}
	var c LiveCanary
	err = s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		c, err = s.newCanary(r.Context(), tx, p, spec)
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusCreated, c)
}

// deleteCanary revokes the canary: every planted copy is removed from its store by the runner, then the canary
// goes. Until then it is hidden and no longer alerts.
func (s *Server) deleteCanary(w http.ResponseWriter, r *http.Request, p *Principal) error {
	id := r.PathValue("id")
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		if err := retireCanary(r.Context(), tx, id); err != nil {
			return err
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "canary.delete", "canary/"+id, nil)
	})
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

type CanarySighting struct {
	ID         int64      `db:"id" json:"id"`
	CanaryID   string     `db:"canary_id" json:"canary_id"`
	Canary     string     `db:"canary" json:"canary"`
	Kind       string     `db:"kind" json:"kind"`
	At         time.Time  `db:"at" json:"at"`
	Source     string     `db:"source" json:"source"`
	Reporter   string     `db:"reporter" json:"reporter"`
	Context    string     `db:"context" json:"context"`
	Status     string     `db:"status" json:"status"`
	ResolvedBy *string    `db:"resolved_by" json:"resolved_by"`
	ResolvedAt *time.Time `db:"resolved_at" json:"resolved_at"`
	OldVersion bool       `db:"old_version" json:"old_version"` // the value a rotation replaced, seen in its grace window
}

func (s *Server) listCanarySightings(w http.ResponseWriter, r *http.Request, p *Principal) error {
	q := r.URL.Query()
	out, err := collect[CanarySighting](s, r, p, `SELECT x.id, x.canary_id::text, c.name AS canary, c.kind, x.at, x.source, x.reporter, x.context, x.status, x.resolved_by, x.resolved_at, x.old_version
		FROM canary_sightings x JOIN live_canaries c ON c.id = x.canary_id
		WHERE ($1 = '' OR x.canary_id::text = $1) AND ($2 = '' OR x.status = $2) ORDER BY x.at DESC, x.id DESC LIMIT 500`, q.Get("canary"), q.Get("status"))
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

func (s *Server) updateCanarySighting(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		Status string `json:"status"`
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	if in.Status != "open" && in.Status != "resolved" {
		return errf(http.StatusBadRequest, "status must be open or resolved")
	}
	id := r.PathValue("id")
	if err := s.exec(r, p, "canary.sighting."+in.Status, "canary-sighting/"+id, `UPDATE canary_sightings SET status=$2,
		resolved_by = CASE WHEN $2 = 'resolved' THEN $3 END, resolved_at = CASE WHEN $2 = 'resolved' THEN now() END WHERE id::text=$1`, id, in.Status, p.Email); err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]string{"id": id, "status": in.Status})
}

// s.sighting caps ingest calls per org per minute; canaryBurst caps recorded sightings per canary per minute,
// so a flood can fill neither the table nor the connector outbox.

const canaryBurst = 30

type sighted struct {
	CanaryID string `json:"canary_id"`
	Canary   string `json:"canary"`
	Kind     string `json:"kind"`
	RunID    string `json:"run_id,omitempty"` // a run's canary seen after the run (see sightRunCanaries)
	Recorded bool   `json:"recorded"`         // false when the per-minute cap was reached
}

// ingestSightings scans reported text for the org's active canaries.
func (s *Server) ingestSightings(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		Text   string `json:"text"`
		Source string `json:"source"`
	}
	if err := readJSONMax(r, &in, 1<<20); err != nil {
		return err
	}
	if strings.TrimSpace(in.Text) == "" {
		return errf(http.StatusBadRequest, "text is required")
	}
	if ok, err := s.sighting.allow(r.Context(), p.OrgID); err != nil {
		return err
	} else if !ok {
		return errf(http.StatusTooManyRequests, "sighting ingest rate limit reached; try again in a minute")
	}
	source := truncate(strings.TrimSpace(in.Source), 120)
	if source == "" {
		source = "ingest"
	}
	var hits []sighted
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		var err error
		hits, err = s.sightCanaries(r.Context(), tx, p.OrgID, in.Text, source, p.Email)
		return err
	})
	if err != nil {
		return err
	}
	if hits == nil {
		hits = []sighted{}
	}
	return writeJSON(w, http.StatusOK, map[string]any{"sightings": hits})
}

// canaryCatch scans requests to a tripwire catch endpoint for the owning org's canaries (a canary API key sent to
// a decoy API URL, say) before the tripwire itself answers. It never changes the response.
func (s *Server) canaryCatch(next func(http.ResponseWriter, *http.Request) error) func(http.ResponseWriter, *http.Request) error {
	return func(w http.ResponseWriter, r *http.Request) error {
		// the catch endpoints are public and each hit decrypts the org's canaries: cap the work one client can cause.
		// Over the cap the decoy still answers (unrecorded); the per-tripwire burst cap already drops floods.
		ip := s.clientIP(r)
		ok, err := s.catch.allow(r.Context(), ip)
		if err != nil {
			s.Log.Warn("tripwire rate limit", "err", err)
		}
		if err != nil || !ok {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"upstream temporarily unavailable, retry later"}`))
			return nil
		}
		if token := r.PathValue("token"); len(token) == 32 && s.box != nil {
			body, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
			var b strings.Builder
			b.WriteString(r.Method + " " + r.URL.RequestURI() + "\n")
			for k, vs := range r.Header {
				b.WriteString(k + ": " + strings.Join(vs, ", ") + "\n")
			}
			b.Write(body)
			err := s.DB.AsSystem(r.Context(), func(tx pgx.Tx) error {
				var org, name string
				err := tx.QueryRow(r.Context(), `SELECT org_id::text, name FROM tripwires WHERE token=$1 AND enabled`, token).Scan(&org, &name)
				if errors.Is(err, pgx.ErrNoRows) {
					return nil
				}
				if err != nil {
					return err
				}
				_, err = s.sightCanaries(r.Context(), tx, org, b.String(), "tripwire:"+name, "tripwire")
				return err
			})
			if err != nil {
				s.Log.Warn("canary scan", "err", err)
			}
		}
		return next(w, r)
	}
}

var anyDigit = regexp.MustCompile(`\d`)

// needles are the strings that betray a canary: the value, and for a database URL also its password alone.
func needles(kind, value string) []string {
	out := []string{value}
	if kind == "db_url" {
		if u, err := url.Parse(value); err == nil {
			if pw, ok := u.User.Password(); ok && len(pw) >= 8 {
				out = append(out, pw)
			}
		}
	}
	return out
}

// matchCanary reports whether text carries the canary verbatim or, for phone and card numbers, written with
// separators ("+1 (202) 555-0142", "4000 0012 ...").
func matchCanary(kind, value, text string) (found, reformatted bool) {
	for _, n := range needles(kind, value) {
		if strings.Contains(text, n) {
			return true, false
		}
	}
	if len(canary.Set{kind: value}.Find(text)) > 0 {
		return true, true
	}
	return false, false
}

// excerpt is the text around a canary with every canary of the org redacted, so a sighting record never stores a
// canary value; when a number matched only in reformatted form, all digits are masked.
func excerpt(clean, name string, maskDigits bool) string {
	out := truncate(clean, 240)
	if i := strings.Index(clean, "[canary:"+name+"]"); i >= 0 {
		out = clean[max(0, i-120):min(len(clean), i+len(name)+9+120)]
	}
	if maskDigits {
		out = anyDigit.ReplaceAllString(out, "•")
	}
	return strings.ToValidUTF8(out, "\uFFFD") // a replacement char, so dropping bytes cannot splice a value back together
}

// sightCanaries records a sighting, an alert and a critical event for every active canary of org found in text.
func (s *Server) sightCanaries(ctx context.Context, tx pgx.Tx, org, text, source, reporter string) ([]sighted, error) {
	type row struct {
		id, name, kind                   string
		sealed, needle, prev, prevNeedle []byte
		recent                           int
	}
	var cs []row
	rows, _ := tx.Query(ctx, `SELECT c.id::text, c.name, c.kind, c.sealed, c.needle_sealed,
		CASE WHEN c.prev_until > now() THEN c.prev_sealed END, CASE WHEN c.prev_until > now() THEN c.prev_needle_sealed END,
		(SELECT count(*) FROM canary_sightings x WHERE x.canary_id = c.id AND x.at > now() - interval '1 minute')
		FROM live_canaries c WHERE c.org_id=$1 AND c.enabled`, org)
	for rows.Next() {
		var c row
		if err := rows.Scan(&c.id, &c.name, &c.kind, &c.sealed, &c.needle, &c.prev, &c.prevNeedle, &c.recent); err != nil {
			rows.Close()
			return nil, err
		}
		cs = append(cs, c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	type live struct {
		row
		found, reformatted, old bool
	}
	var ls []live
	clean, mask := text, false
	for _, c := range cs {
		cur, err := s.openWatched(c.id, c.sealed, c.needle)
		if err != nil {
			s.Log.Warn("canary unseal", "canary", c.id, "err", err)
			continue
		}
		prev, _ := s.openWatched(c.id, c.prev, c.prevNeedle) // the rotated-out version, during its grace window
		l := live{row: c}
		for i, vs := range [][]string{cur, prev} {
			for _, v := range vs {
				if l.found {
					break
				}
				l.found, l.reformatted = matchCanary(c.kind, v, text)
				l.old = l.found && i == 1
			}
		}
		mask = mask || l.reformatted
		for _, v := range append(cur, prev...) {
			for _, n := range needles(c.kind, v) {
				clean = strings.ReplaceAll(clean, n, "[canary:"+c.name+"]")
			}
		}
		ls = append(ls, l)
	}
	var out []sighted
	for _, l := range ls {
		if !l.found {
			continue
		}
		c := l.row
		h := sighted{CanaryID: c.id, Canary: c.name, Kind: c.kind, Recorded: c.recent < canaryBurst}
		out = append(out, h)
		if !h.Recorded {
			continue
		}
		var sid int64
		if err := tx.QueryRow(ctx, `INSERT INTO canary_sightings (org_id, canary_id, source, reporter, context, old_version) VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`,
			org, c.id, source, truncate(reporter, 200), excerpt(clean, c.name, mask), l.old).Scan(&sid); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(ctx, `UPDATE live_canaries SET sightings = sightings + 1, last_seen_at = now() WHERE id::text=$1`, c.id); err != nil {
			return nil, err
		}
		mCanary.Inc() // shortcut: counted before commit, so a rolled-back sighting still counts; move after commit if that matters
		// Notifier webhooks (Slack, Teams) format tripwire payloads already; a canary sighting is one.
		payload, _ := json.Marshal(map[string]any{"type": "holdfast.tripwire.triggered", "tripwire": "canary " + c.name, "canary_id": c.id,
			"source_ip": source, "method": "SIGHTING", "path": c.kind, "at": time.Now().UTC()})
		if _, err := tx.Exec(ctx, `INSERT INTO outbox (org_id, notifier_id, payload) SELECT org_id, id, $2 FROM notifiers WHERE org_id=$1 AND enabled`, org, payload); err != nil {
			return nil, err
		}
		// Its own event type, routed to paging and SIEM connectors like a tripwire; data.channel stays for older consumers.
		if err := emitEvent(ctx, tx, org, &Event{Type: evCanary, Severity: "critical", Path: "/canaries", Actor: reporter,
			Summary: fmt.Sprintf("Live canary %q (%s) was sighted via %s", c.name, c.kind, source),
			Data:    map[string]any{"channel": "canary", "canary": c.name, "canary_id": c.id, "kind": c.kind, "source": source, "reporter": reporter, "sighting_id": sid}}); err != nil {
			return nil, err
		}
		if err := audit(ctx, tx, org, reporter, "canary.sighted", "canary/"+c.id, map[string]any{"source": source, "sighting_id": sid}); err != nil {
			return nil, err
		}
		if err := s.autoHalt(ctx, tx, org, "canary", c.id, c.name); err != nil {
			return nil, err
		}
	}
	late, err := s.sightRunCanaries(ctx, tx, org, text, source, reporter)
	if err != nil {
		return nil, err
	}
	return append(out, late...), nil
}
