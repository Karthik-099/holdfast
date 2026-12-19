package server

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// publicTrust serves an org's opt-in trust page: aggregate assurance only, never target names,
// prompts, canaries or findings detail.
func (s *Server) publicTrust(w http.ResponseWriter, r *http.Request) error {
	slug := r.PathValue("slug")
	if !slugRe.MatchString(slug) {
		return errNotFound
	}
	ip := s.clientIP(r)
	var err error
	if ok, err := newLimiter(s.DB, "trust-ip", badgeLimit, time.Minute).allow(r.Context(), ip); err != nil || !ok {
		return errf(http.StatusTooManyRequests, "slow down") // public and several queries deep: cap it per client
	}
	ctx := r.Context()
	var out struct {
		Org          string         `json:"org"`
		Score        int            `json:"score"`
		Trend        []posturePoint `json:"trend"`
		Verdicts     map[string]int `json:"verdicts_90d"`
		Scenarios    int            `json:"scenarios_exercised_90d"`
		Attestations int            `json:"signed_attestations"`
		Frameworks   []string       `json:"frameworks"`
		LastAssessed *time.Time     `json:"last_assessed"`
	}
	err = s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		var orgID string
		if err := tx.QueryRow(ctx, `SELECT id, name FROM orgs WHERE trust_slug=$1 AND trust_enabled`, slug).Scan(&orgID, &out.Org); err != nil {
			return err
		}
		if on, err := s.featureOn(ctx, orgID, "evidence.public_badges"); err != nil || !on {
			return cmp.Or[error](err, errNotFound)
		}
		c, err := countPosture(ctx, tx, orgID)
		if err != nil {
			return err
		}
		out.Score = c.score()
		rows, _ := tx.Query(ctx, `SELECT at, score FROM (SELECT at, score FROM posture_snapshots WHERE org_id=$1 ORDER BY at DESC LIMIT 90) s ORDER BY at`, orgID)
		if out.Trend, err = pgx.CollectRows(rows, pgx.RowToStructByPos[posturePoint]); err != nil {
			return err
		}
		out.Verdicts = map[string]int{}
		rows, _ = tx.Query(ctx, `SELECT verdict, count(*) FROM runs WHERE org_id=$1 AND status='completed' AND verdict IS NOT NULL
			AND finished_at > now() - interval '90 days' GROUP BY verdict`, orgID)
		var v string
		var n int
		if _, err := pgx.ForEachRow(rows, []any{&v, &n}, func() error { out.Verdicts[v] = n; return nil }); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT count(DISTINCT scenario_id), max(finished_at) FROM runs WHERE org_id=$1 AND status='completed'
			AND finished_at > now() - interval '90 days'`, orgID).Scan(&out.Scenarios, &out.LastAssessed); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM attestations WHERE org_id=$1`, orgID).Scan(&out.Attestations); err != nil {
			return err
		}
		// frameworks touched by the controls of scenarios exercised in the window
		rows, _ = tx.Query(ctx, `SELECT DISTINCT split_part(c, ':', 1) FROM runs r JOIN scenarios s ON s.id=r.scenario_id AND s.sha256=r.scenario_sha256,
			jsonb_array_elements_text(coalesce(s.spec->'controls','[]')) c
			WHERE r.org_id=$1 AND r.status='completed' AND r.finished_at > now() - interval '90 days' ORDER BY 1`, orgID)
		out.Frameworks, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	if err != nil {
		return err
	}
	if out.Trend == nil {
		out.Trend = []posturePoint{}
	}
	if out.Frameworks == nil {
		out.Frameworks = []string{}
	}
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set("Access-Control-Allow-Origin", "*") // embeddable on the org's own site
	return writeJSON(w, http.StatusOK, out)
}

// formatPayload reshapes the generic event JSON for chat webhooks. Unknown formats pass through.
func formatPayload(format string, payload []byte) []byte {
	if format != "slack" && format != "teams" {
		return payload
	}
	var ev struct {
		Type         string       `json:"type"`
		Verdict      *string      `json:"verdict"`
		ScenarioName string       `json:"scenario_name"`
		Cluster      string       `json:"cluster"`
		Target       string       `json:"target"`
		RunID        string       `json:"run_id"`
		Reasons      []string     `json:"reasons"`
		Provider     string       `json:"provider"`
		Events       []driftEvent `json:"events"`
		Tripwire     string       `json:"tripwire"`
		SourceIP     string       `json:"source_ip"`
		Method       string       `json:"method"`
		Path         string       `json:"path"`
		Title        string       `json:"title"` // vulnerability events carry their own text
		Lines        []string     `json:"lines"`
	}
	if json.Unmarshal(payload, &ev) != nil {
		return payload
	}
	var title string
	var lines []string
	switch ev.Type {
	case "holdfast.run.completed":
		verdict := "UNKNOWN"
		if ev.Verdict != nil {
			verdict = *ev.Verdict
		}
		title = fmt.Sprintf("Holdfast: %s — %s", verdict, ev.ScenarioName)
		lines = append(lines, fmt.Sprintf("Cluster %s · target %s · run %s", ev.Cluster, ev.Target, ev.RunID))
		lines = append(lines, ev.Reasons...)
	case "holdfast.posture.drift":
		title = fmt.Sprintf("Holdfast: %d new posture finding(s) in %s", len(ev.Events), ev.Provider)
		for i, e := range ev.Events {
			if i == 20 {
				lines = append(lines, fmt.Sprintf("…and %d more", len(ev.Events)-20))
				break
			}
			lines = append(lines, fmt.Sprintf("[%s] %s — %s", strings.ToUpper(e.Severity), e.Name, e.Title))
		}
	case "holdfast.tripwire.triggered":
		title = "Holdfast: tripwire triggered — " + ev.Tripwire
		lines = append(lines, tripwireLine(ev.Tripwire, ev.SourceIP, ev.Method, ev.Path),
			"A decoy that nothing legitimate uses was touched. Treat the agent or data store where it was planted as compromised.")
	case "holdfast.vuln.matched", "holdfast.vuln.overdue", "holdfast.vuln.resolved":
		title, lines = ev.Title, ev.Lines
	default:
		return payload
	}
	body := strings.Join(lines, "\n")
	var out any
	if format == "slack" {
		out = map[string]any{"text": title, "blocks": []any{
			map[string]any{"type": "header", "text": map[string]any{"type": "plain_text", "text": truncate(title, 150)}},
			map[string]any{"type": "section", "text": map[string]any{"type": "mrkdwn", "text": truncate(body, 2900)}},
		}}
	} else { // Teams workflow webhook: an Adaptive Card attachment
		out = map[string]any{"type": "message", "attachments": []any{map[string]any{
			"contentType": "application/vnd.microsoft.card.adaptive",
			"content": map[string]any{"type": "AdaptiveCard", "version": "1.4", "body": []any{
				map[string]any{"type": "TextBlock", "text": title, "weight": "Bolder", "size": "Medium", "wrap": true},
				map[string]any{"type": "TextBlock", "text": body, "wrap": true},
			}},
		}}}
	}
	b, _ := json.Marshal(out)
	return b
}
