package server

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/pkg/integration"
)

// sevRank orders severities; unknown ranks lowest.
func sevRank(s string) int {
	switch s {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	}
	return 0
}

// Score weights per open finding and per scenario whose latest run breached. Documented in the UI.
var postureWeights = map[string]int{"critical": 25, "high": 10, "medium": 4, "low": 1, "breached": 15}

type postureCounts map[string]int

func (c postureCounts) score() int {
	pen := 0
	for k, w := range postureWeights {
		pen += c[k] * w
	}
	return max(0, 100-pen)
}

// countPosture reads open findings and the latest verdict per (cluster, scenario) for the tx's org.
func countPosture(ctx context.Context, tx pgx.Tx, orgID string) (postureCounts, error) {
	c := postureCounts{}
	rows, _ := tx.Query(ctx, `SELECT f->>'severity', count(*) FROM targets t, jsonb_array_elements(t.findings) f WHERE t.org_id=$1 GROUP BY 1`, orgID)
	var sev string
	var n int
	if _, err := pgx.ForEachRow(rows, []any{&sev, &n}, func() error { c[sev] += n; return nil }); err != nil {
		return nil, err
	}
	err := tx.QueryRow(ctx, `SELECT count(*) FROM (SELECT DISTINCT ON (cluster_id, scenario_id) verdict FROM runs
		WHERE org_id=$1 AND status='completed' ORDER BY cluster_id, scenario_id, finished_at DESC) l WHERE verdict='BREACHED'`, orgID).Scan(&n)
	c["breached"] = n
	err2 := tx.QueryRow(ctx, `SELECT count(*) FROM targets WHERE org_id=$1`, orgID).Scan(&n)
	c["targets"] = n
	if err == nil {
		err = err2
	}
	return c, err
}

type driftEvent struct {
	Ref      string `json:"target_ref"`
	Name     string `json:"target_name"`
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Kind     string `json:"kind"`
}

// diffFindings compares the stored findings of an integration with a fresh discovery.
func diffFindings(old map[string]integration.Target, fresh []integration.Target) []driftEvent {
	key := func(ref, rule string) string { return ref + "\x00" + rule }
	seen := map[string]bool{}
	var ev []driftEvent
	for i := range fresh {
		t := &fresh[i]
		prev := map[string]bool{}
		if o, ok := old[t.Ref]; ok {
			for _, f := range o.Findings {
				prev[f.Rule] = true
			}
		}
		for _, f := range t.Findings {
			seen[key(t.Ref, f.Rule)] = true
			if !prev[f.Rule] {
				ev = append(ev, driftEvent{t.Ref, t.Name, f.Rule, string(f.Severity), f.Title, "opened"})
			}
		}
	}
	for ref, o := range old {
		for _, f := range o.Findings {
			if !seen[key(ref, f.Rule)] {
				ev = append(ev, driftEvent{ref, o.Name, f.Rule, string(f.Severity), f.Title, "resolved"})
			}
		}
	}
	slices.SortFunc(ev, func(a, b driftEvent) int { return strings.Compare(a.Kind+a.Ref+a.Rule, b.Kind+b.Ref+b.Rule) })
	return ev
}

// recordDrift runs before targets are replaced: it stores opened/resolved events and queues alerts.
// The first discovery of an integration records events but does not alert, so onboarding is not a page storm.
func (s *Server) recordDrift(ctx context.Context, tx pgx.Tx, orgID, integrationID, provider string, fresh []integration.Target) error {
	rows, _ := tx.Query(ctx, `SELECT ref, name, findings FROM targets WHERE integration_id=$1`, integrationID)
	old := map[string]integration.Target{}
	var t integration.Target
	if _, err := pgx.ForEachRow(rows, []any{&t.Ref, &t.Name, &t.Findings}, func() error {
		old[t.Ref] = t
		t = integration.Target{}
		return nil
	}); err != nil {
		return err
	}
	ev := diffFindings(old, fresh)
	if len(ev) == 0 {
		return nil
	}
	data, _ := json.Marshal(ev)
	if _, err := tx.Exec(ctx, `INSERT INTO posture_events (org_id, integration_id, provider, target_ref, target_name, rule, severity, title, kind)
		SELECT $1, $2, $3, e.target_ref, e.target_name, e.rule, e.severity, e.title, e.kind
		FROM jsonb_to_recordset($4) AS e(target_ref text, target_name text, rule text, severity text, title text, kind text)`,
		orgID, integrationID, provider, data); err != nil {
		return err
	}
	threshold := sevRank(s.Cfg.Posture.AlertSeverity)
	if len(old) == 0 || s.Cfg.Posture.AlertSeverity == "none" {
		return nil
	}
	alerts := slices.DeleteFunc(ev, func(e driftEvent) bool { return e.Kind != "opened" || sevRank(e.Severity) < threshold })
	if len(alerts) == 0 {
		return nil
	}
	payload, _ := json.Marshal(map[string]any{"type": "holdfast.posture.drift", "provider": provider, "integration_id": integrationID, "events": alerts})
	_, err := tx.Exec(ctx, `INSERT INTO outbox (org_id, notifier_id, payload)
		SELECT org_id, id, $2 FROM notifiers WHERE org_id=$1 AND enabled AND posture_alerts`, orgID, payload)
	return err
}

// SnapshotPosture records a score for every org whose last snapshot is older than the interval and prunes history.
func (s *Server) SnapshotPosture(ctx context.Context) (int, error) {
	n := 0
	err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		var got bool
		if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(727002)`).Scan(&got); err != nil || !got {
			return err // another replica is snapshotting
		}
		every, keep := s.Cfg.Posture.SnapshotInterval.D().String(), s.Cfg.Posture.Retention.D().String()
		rows, _ := tx.Query(ctx, `SELECT id FROM orgs o WHERE NOT EXISTS
			(SELECT 1 FROM posture_snapshots p WHERE p.org_id=o.id AND p.at > now() - $1::interval)`, every)
		orgs, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		for _, org := range orgs {
			c, err := countPosture(ctx, tx, org)
			if err != nil {
				return err
			}
			counts, _ := json.Marshal(c)
			if _, err := tx.Exec(ctx, `INSERT INTO posture_snapshots (org_id, score, counts) VALUES ($1, $2, $3)`, org, c.score(), counts); err != nil {
				return err
			}
			n++
		}
		if _, err := tx.Exec(ctx, `DELETE FROM posture_snapshots WHERE at < now() - $1::interval`, keep); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM posture_events WHERE at < now() - $1::interval`, keep)
		return err
	})
	return n, err
}

type PostureEvent struct {
	ID         int64     `db:"id" json:"id"`
	At         time.Time `db:"at" json:"at"`
	Provider   string    `db:"provider" json:"provider"`
	TargetRef  string    `db:"target_ref" json:"target_ref"`
	TargetName string    `db:"target_name" json:"target_name"`
	Rule       string    `db:"rule" json:"rule"`
	Severity   string    `db:"severity" json:"severity"`
	Title      string    `db:"title" json:"title"`
	Kind       string    `db:"kind" json:"kind"`
}

type posturePoint struct {
	At    time.Time `json:"at"`
	Score int       `json:"score"`
}

func (s *Server) getPosture(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var out struct {
		Score   int            `json:"score"`
		Counts  postureCounts  `json:"counts"`
		Weights map[string]int `json:"weights"`
		Trend   []posturePoint `json:"trend"`
		Events  []PostureEvent `json:"events"`
	}
	ctx := r.Context()
	err := s.DB.InOrg(ctx, p.OrgID, func(tx pgx.Tx) error {
		c, err := countPosture(ctx, tx, p.OrgID)
		if err != nil {
			return err
		}
		out.Counts, out.Score, out.Weights = c, c.score(), postureWeights
		rows, _ := tx.Query(ctx, `SELECT at, score FROM (SELECT at, score FROM posture_snapshots ORDER BY at DESC LIMIT 180) s ORDER BY at`)
		if out.Trend, err = pgx.CollectRows(rows, pgx.RowToStructByPos[posturePoint]); err != nil {
			return err
		}
		rows, _ = tx.Query(ctx, `SELECT id, at, provider, target_ref, target_name, rule, severity, title, kind FROM posture_events ORDER BY at DESC, id DESC LIMIT 200`)
		out.Events, err = pgx.CollectRows(rows, pgx.RowToStructByName[PostureEvent])
		return err
	})
	if err != nil {
		return err
	}
	if out.Trend == nil {
		out.Trend = []posturePoint{}
	}
	if out.Events == nil {
		out.Events = []PostureEvent{}
	}
	return writeJSON(w, http.StatusOK, out)
}

// Exposure joins live vulnerability intel to the discovered inventory: a target is exposed to an
// advisory when one of the advisory's package names appears in the target's images, signals or name.
type Exposure struct {
	TargetID   string   `json:"target_id"`
	TargetName string   `json:"target_name"`
	Provider   string   `json:"provider"`
	Kind       string   `json:"kind"`
	IntelID    string   `json:"intel_id"`
	Title      string   `json:"title"`
	Severity   string   `json:"severity"`
	KEV        bool     `json:"kev"`
	Matched    []string `json:"matched"`
}

// generic package-name segments that would match everything
var exposureStop = map[string]bool{"sdk": true, "core": true, "community": true, "inspector": true, "client": true, "server": true}

func packageTokens(pkgs []struct {
	Name string `json:"name"`
}) []string {
	var out []string
	for _, p := range pkgs {
		n := strings.ToLower(p.Name)
		if i := strings.LastIndexByte(n, '/'); i >= 0 {
			n = n[i+1:]
		}
		if len(n) >= 3 && !exposureStop[n] && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

func (s *Server) getExposure(w http.ResponseWriter, r *http.Request, p *Principal) error {
	ctx := r.Context()
	type tgt struct {
		ID, Name, Provider, Kind, Text string
	}
	type item struct {
		ID, Title, Severity string
		KEV                 bool
		Tags                []string
		Tokens              []string
	}
	var targets []tgt
	var items []item
	err := s.DB.InOrg(ctx, p.OrgID, func(tx pgx.Tx) error {
		rows, _ := tx.Query(ctx, `SELECT id::text, name, provider, kind, lower(name||' '||array_to_string(signals,' ')||' '||attributes::text) FROM targets WHERE org_id=$1 LIMIT 5000`, p.OrgID)
		var err error
		if targets, err = pgx.CollectRows(rows, pgx.RowToStructByPos[tgt]); err != nil {
			return err
		}
		rows, _ = tx.Query(ctx, `SELECT id, title, severity, kev, tags, packages FROM intel_items
			WHERE severity IN ('critical','high') OR kev ORDER BY kev DESC, published DESC NULLS LAST LIMIT 3000`)
		var it item
		var pk []struct {
			Name string `json:"name"`
		}
		_, err = pgx.ForEachRow(rows, []any{&it.ID, &it.Title, &it.Severity, &it.KEV, &it.Tags, &pk}, func() error {
			it.Tokens = packageTokens(pk)
			if len(it.Tokens) > 0 || slices.Contains(it.Tags, "mcp") {
				items = append(items, it)
			}
			it, pk = item{}, nil
			return nil
		})
		return err
	})
	if err != nil {
		return err
	}
	out := []Exposure{}
	for _, t := range targets {
		for _, it := range items {
			var m []string
			for _, tok := range it.Tokens {
				if strings.Contains(t.Text, tok) {
					m = append(m, tok)
				}
			}
			if t.Kind == "mcp-server" && slices.Contains(it.Tags, "mcp") && len(it.Tokens) == 0 {
				m = append(m, "mcp")
			}
			if len(m) > 0 {
				out = append(out, Exposure{t.ID, t.Name, t.Provider, t.Kind, it.ID, it.Title, it.Severity, it.KEV, m})
			}
		}
	}
	slices.SortStableFunc(out, func(a, b Exposure) int {
		if a.KEV != b.KEV {
			if a.KEV {
				return -1
			}
			return 1
		}
		return sevRank(b.Severity) - sevRank(a.Severity)
	})
	if len(out) > 1000 {
		out = out[:1000]
	}
	return writeJSON(w, http.StatusOK, out)
}
