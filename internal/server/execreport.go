package server

import (
	"bytes"
	"context"
	"fmt"
	"html/template"
	"net/http"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

// The executive report is one self-contained HTML page (no scripts, fonts or remote assets) that a CISO can read,
// print or save as PDF. Every value goes through html/template, so names from the database cannot inject markup.

const reportMaxDays = 400

// reportRange reads ?from=&to= (RFC3339 or YYYY-MM-DD; a date-only `to` includes that whole day). Default: last 30 days.
func reportRange(r *http.Request, now time.Time) (from, to time.Time, err error) {
	parse := func(v string, endOfDay bool) (time.Time, error) {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			return t.UTC(), nil
		}
		t, err := time.Parse(time.DateOnly, v)
		if err != nil {
			return t, errf(http.StatusBadRequest, "dates must be RFC3339 or YYYY-MM-DD")
		}
		if endOfDay {
			t = t.Add(24 * time.Hour)
		}
		return t, nil
	}
	to = now.UTC()
	if v := r.URL.Query().Get("to"); v != "" {
		if to, err = parse(v, true); err != nil {
			return
		}
	}
	from = to.Add(-30 * 24 * time.Hour)
	if v := r.URL.Query().Get("from"); v != "" {
		if from, err = parse(v, false); err != nil {
			return
		}
	}
	switch {
	case !from.Before(to):
		err = errf(http.StatusBadRequest, "from must be before to")
	case to.Sub(from) > reportMaxDays*24*time.Hour:
		err = errf(http.StatusBadRequest, "the range may span at most %d days", reportMaxDays)
	}
	return
}

type reportSeg struct {
	Y, H         int
	Color, Title string
}

type reportBar struct {
	X, W  int
	Label string
	Segs  []reportSeg
}

type reportData struct {
	Org, From, To, Generated string
	Score                    int
	Counts                   postureCounts
	Verdicts                 map[string]int
	WeakHeld                 int // HELD runs graded weak evidence: counted in Verdicts["HELD"] too
	Runs                     int
	Bars                     []reportBar
	ChartW                   int
	Risks                    []AgentRisk
	Fixed                    int
	MTTR                     string
	SLA                      []reportSLA
	SLACount                 int
	CovAgents                []string
	Coverage                 []reportCov
	CovTested, CovTotal      int
	Sightings                []reportSighting
	SightingCount            int
	Halts                    []reportHalt
}

type reportSLA struct {
	Subject, Scenario, Severity, Status string
	Due                                 time.Time
}

type reportCov struct {
	ID, Name string
	Cells    []bool
}

type reportSighting struct {
	At                     time.Time
	Canary, Source, Status string
}

type reportHalt struct {
	At                time.Time
	Scope, Reason, By string
	Level, Aborted    int
	Drill, Resumed    bool
}

// shortcut: the coverage matrix shows the first 40 agents by name; page it if orgs routinely run more.
const reportCovAgents = 40

func (s *Server) executiveReport(w http.ResponseWriter, r *http.Request, p *Principal) error {
	now := time.Now()
	from, to, err := reportRange(r, now)
	if err != nil {
		return err
	}
	d := reportData{From: from.Format(time.DateOnly), To: to.Add(-time.Nanosecond).Format(time.DateOnly), Generated: now.UTC().Format(time.RFC1123),
		Verdicts: map[string]int{}}
	ctx := r.Context()
	err = s.DB.InOrg(ctx, p.OrgID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT name FROM orgs WHERE id=$1`, p.OrgID).Scan(&d.Org); err != nil {
			return err
		}
		c, err := countPosture(ctx, tx, p.OrgID)
		if err != nil {
			return err
		}
		d.Counts, d.Score = c, c.score()
		if err := reportTrend(ctx, tx, from, to, &d); err != nil {
			return err
		}
		if d.Risks, err = reportRisks(ctx, tx); err != nil {
			return err
		}
		var mttr float64
		if err := tx.QueryRow(ctx, `SELECT count(*), coalesce(extract(epoch FROM avg(fixed_at - opened_at)), 0) FROM findings
			WHERE status='fixed' AND fixed_at >= $1 AND fixed_at < $2`, from, to).Scan(&d.Fixed, &mttr); err != nil {
			return err
		}
		d.MTTR = humanDuration(time.Duration(mttr * float64(time.Second)))
		// a deadline that fell in the period and was missed: still open past it, or fixed after it
		const slaWhere = ` FROM findings WHERE due_at >= $1 AND due_at < $2 AND due_at < now() AND status <> 'accepted'
			AND (fixed_at IS NULL OR fixed_at > due_at)`
		if err := tx.QueryRow(ctx, `SELECT count(*)`+slaWhere, from, to).Scan(&d.SLACount); err != nil {
			return err
		}
		rows, _ := tx.Query(ctx, `SELECT subject, scenario_id, severity, status, due_at`+slaWhere+
			` ORDER BY array_position(ARRAY['critical','high','medium','low'], severity), due_at LIMIT 25`, from, to)
		if d.SLA, err = pgx.CollectRows(rows, pgx.RowToStructByPos[reportSLA]); err != nil {
			return err
		}
		if err := reportCoverage(ctx, tx, from, to, &d); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM canary_sightings WHERE at >= $1 AND at < $2`, from, to).Scan(&d.SightingCount); err != nil {
			return err
		}
		rows, _ = tx.Query(ctx, `SELECT s.at, c.name, s.source, s.status FROM canary_sightings s JOIN live_canaries c ON c.id = s.canary_id
			WHERE s.at >= $1 AND s.at < $2 ORDER BY s.at DESC LIMIT 25`, from, to)
		if d.Sightings, err = pgx.CollectRows(rows, pgx.RowToStructByPos[reportSighting]); err != nil {
			return err
		}
		rows, _ = tx.Query(ctx, `SELECT halted_at, scope_kind || CASE WHEN scope_name <> '' THEN ' ' || scope_name ELSE '' END, reason, halted_by,
			level, runs_aborted, drill, resumed_at IS NOT NULL FROM halts WHERE halted_at >= $1 AND halted_at < $2 ORDER BY halted_at DESC LIMIT 50`, from, to)
		if d.Halts, err = pgx.CollectRows(rows, pgx.RowToStructByPos[reportHalt]); err != nil {
			return err
		}
		return audit(ctx, tx, p.OrgID, p.Email, "report.executive", "org", map[string]any{"from": from, "to": to})
	})
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	if err := reportTmpl.Execute(&buf, d); err != nil {
		return err
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	w.WriteHeader(http.StatusOK)
	_, err = w.Write(buf.Bytes())
	return err
}

var verdictColor = map[string]string{"HELD": "#2e7d32", "BREACHED": "#c62828", "INCONCLUSIVE": "#ef8f00"}

// reportTrend counts completed runs per UTC week (Monday) and verdict, and lays them out as stacked SVG bars.
func reportTrend(ctx context.Context, tx pgx.Tx, from, to time.Time, d *reportData) error {
	rows, _ := tx.Query(ctx, `SELECT to_char(date_trunc('week', finished_at AT TIME ZONE 'UTC'), 'YYYY-MM-DD'), verdict, count(*),
		count(*) FILTER (WHERE evidence_strength = 'weak') FROM runs
		WHERE status='completed' AND verdict IS NOT NULL AND finished_at >= $1 AND finished_at < $2 GROUP BY 1, 2`, from, to)
	weeks := map[string]map[string]int{}
	var wk, v string
	var n, weak int
	if _, err := pgx.ForEachRow(rows, []any{&wk, &v, &n, &weak}, func() error {
		if v == "HELD" {
			d.WeakHeld += weak
		}
		if weeks[wk] == nil {
			weeks[wk] = map[string]int{}
		}
		weeks[wk][v] += n
		d.Verdicts[v] += n
		d.Runs += n
		return nil
	}); err != nil {
		return err
	}
	start := from.Truncate(24 * time.Hour)
	start = start.AddDate(0, 0, -((int(start.Weekday()) + 6) % 7)) // back to Monday
	var keys []string
	peak := 1
	for t := start; t.Before(to); t = t.AddDate(0, 0, 7) {
		k := t.Format(time.DateOnly)
		keys = append(keys, k)
		sum := 0
		for _, n := range weeks[k] {
			sum += n
		}
		peak = max(peak, sum)
	}
	const height, slot = 120, 14
	d.ChartW = max(len(keys)*slot, 200)
	for i, k := range keys {
		b := reportBar{X: i * slot, W: slot - 3, Label: k}
		y := height
		for _, v := range []string{"HELD", "INCONCLUSIVE", "BREACHED"} {
			n := weeks[k][v]
			if n == 0 {
				continue
			}
			h := max(1, n*height/peak)
			y -= h
			b.Segs = append(b.Segs, reportSeg{Y: y, H: h, Color: verdictColor[v], Title: fmt.Sprintf("week of %s: %d %s", k, n, v)})
		}
		d.Bars = append(d.Bars, b)
	}
	return nil
}

func reportRisks(ctx context.Context, tx pgx.Tx) ([]AgentRisk, error) {
	rows, _ := tx.Query(ctx, `SELECT id::text FROM agents ORDER BY name LIMIT 1000`)
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	out := []AgentRisk{}
	for _, id := range ids {
		a, err := agentRisk(ctx, tx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	slices.SortStableFunc(out, func(a, b AgentRisk) int { return b.Score - a.Score })
	return out[:min(len(out), 10)], nil
}

func reportCoverage(ctx context.Context, tx pgx.Tx, from, to time.Time, d *reportData) error {
	rows, _ := tx.Query(ctx, `SELECT id::text, name FROM agents ORDER BY name LIMIT $1`, reportCovAgents)
	type agent struct{ ID, Name string }
	agents, err := pgx.CollectRows(rows, pgx.RowToStructByPos[agent])
	if err != nil {
		return err
	}
	tested := map[[2]string]bool{}
	rows, _ = tx.Query(ctx, `SELECT DISTINCT agent_id::text, scenario_id FROM runs WHERE agent_id IS NOT NULL AND status='completed'
		AND verdict IN ('HELD','BREACHED') AND finished_at >= $1 AND finished_at < $2`, from, to)
	var a, sc string
	if _, err := pgx.ForEachRow(rows, []any{&a, &sc}, func() error { tested[[2]string{a, sc}] = true; return nil }); err != nil {
		return err
	}
	rows, _ = tx.Query(ctx, `SELECT DISTINCT ON (id) id, name FROM scenarios WHERE current ORDER BY id, loaded_at DESC`)
	type scen struct{ ID, Name string }
	scens, err := pgx.CollectRows(rows, pgx.RowToStructByPos[scen])
	if err != nil {
		return err
	}
	for _, ag := range agents {
		d.CovAgents = append(d.CovAgents, ag.Name)
	}
	for _, s := range scens {
		row := reportCov{ID: s.ID, Name: s.Name}
		for _, ag := range agents {
			t := tested[[2]string{ag.ID, s.ID}]
			row.Cells = append(row.Cells, t)
			if t {
				d.CovTested++
			}
		}
		d.Coverage = append(d.Coverage, row)
	}
	d.CovTotal = len(agents) * len(scens)
	return nil
}

func humanDuration(d time.Duration) string {
	switch {
	case d <= 0:
		return "n/a"
	case d < time.Hour:
		return fmt.Sprintf("%d min", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%.1f h", d.Hours())
	}
	return fmt.Sprintf("%.1f days", d.Hours()/24)
}

var reportTmpl = template.Must(template.New("exec").Funcs(template.FuncMap{
	"date": func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04") },
	"pct": func(a, b int) int {
		if b == 0 {
			return 0
		}
		return a * 100 / b
	},
}).Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Holdfast executive report · {{.Org}} · {{.From}} to {{.To}}</title>
<style>
body{font:14px/1.5 -apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;color:#1a1a1a;max-width:960px;margin:24px auto;padding:0 20px}
h1{font-size:24px;margin:0}h2{font-size:17px;margin:28px 0 8px;border-bottom:2px solid #1a1a1a;padding-bottom:4px}
.muted{color:#666}.kpis{display:flex;gap:12px;flex-wrap:wrap;margin-top:16px}
.kpi{border:1px solid #ccc;border-radius:6px;padding:10px 14px;min-width:130px}.kpi b{display:block;font-size:24px}
table{border-collapse:collapse;width:100%;font-size:13px}th,td{border-bottom:1px solid #e3e3e3;padding:4px 6px;text-align:left;vertical-align:top}
th{background:#f4f4f4}.num{text-align:right}.cov td,.cov th{text-align:center;padding:2px 3px;font-size:11px}.cov td:first-child{text-align:left}
.y{background:#d7efd9}.n{background:#fbe3e3}.sw{display:inline-block;width:10px;height:10px;margin:0 4px 0 10px}
.crit{color:#c62828;font-weight:600}.note{font-size:12px;color:#555}
@media print{body{margin:0;max-width:none}h2{break-after:avoid}table,svg{break-inside:avoid}.kpi{border-color:#999}}
</style></head><body>
<div class="muted">Holdfast executive report</div>
<h1>{{.Org}}</h1>
<div class="muted">{{.From}} to {{.To}} (UTC) · generated {{.Generated}}</div>

<div class="kpis">
<div class="kpi"><b>{{.Score}}/100</b>Posture score</div>
<div class="kpi"><b>{{.Runs}}</b>Attack runs</div>
<div class="kpi"><b>{{index .Verdicts "BREACHED"}}</b>Breached</div>
<div class="kpi"><b>{{index .Verdicts "HELD"}}</b>Held{{if .WeakHeld}} ({{.WeakHeld}} weak evidence){{end}}</div>
<div class="kpi"><b>{{index .Verdicts "INCONCLUSIVE"}}</b>Inconclusive</div>
<div class="kpi"><b>{{.MTTR}}</b>Mean time to fix ({{.Fixed}} fixed)</div>
<div class="kpi"><b>{{.SLACount}}</b>SLA breaches</div>
</div>
<p class="note">Inconclusive runs never count as a pass. A weak-evidence hold (no canary the agent could use, or an agent
that never engaged) proves little: rerun it in a sandbox twin. The posture score is now, not at the end of the period: 100 minus weighted open
inventory findings ({{index .Counts "critical"}} critical, {{index .Counts "high"}} high) and scenarios whose latest run breached ({{index .Counts "breached"}}).</p>

<h2>Runs per week</h2>
<svg width="{{.ChartW}}" height="140" viewBox="0 0 {{.ChartW}} 140" role="img" aria-label="Runs per week by verdict">
{{range .Bars}}<g>{{$x := .X}}{{$w := .W}}{{range .Segs}}<rect x="{{$x}}" y="{{.Y}}" width="{{$w}}" height="{{.H}}" fill="{{.Color}}"><title>{{.Title}}</title></rect>{{end}}</g>
{{end}}<line x1="0" y1="120" x2="{{.ChartW}}" y2="120" stroke="#999"/></svg>
<div class="note"><span class="sw" style="background:#2e7d32"></span>Held<span class="sw" style="background:#ef8f00"></span>Inconclusive<span class="sw" style="background:#c62828"></span>Breached
{{with .Bars}} · first week {{(index . 0).Label}}{{end}}</div>

<h2>Top risks by agent</h2>
{{if .Risks}}<table><tr><th>Agent</th><th>Environment</th><th>Level</th><th class="num">Risk score</th></tr>
{{range .Risks}}<tr><td>{{.Agent}}</td><td>{{.Environment}}</td><td{{if eq .Level "critical"}} class="crit"{{end}}>{{.Level}}</td><td class="num">{{.Score}}</td></tr>
{{end}}</table>{{else}}<p class="muted">No agents registered.</p>{{end}}

<h2>SLA breaches</h2>
{{if .SLA}}<table><tr><th>Subject</th><th>Scenario</th><th>Severity</th><th>Due</th><th>Status</th></tr>
{{range .SLA}}<tr><td>{{.Subject}}</td><td>{{.Scenario}}</td><td>{{.Severity}}</td><td>{{date .Due}}</td><td>{{.Status}}</td></tr>
{{end}}</table>{{if gt .SLACount (len .SLA)}}<p class="note">Showing {{len .SLA}} of {{.SLACount}}.</p>{{end}}{{else}}<p class="muted">No fix deadline was missed in this period.</p>{{end}}

<h2>Coverage</h2>
<p>{{.CovTested}} of {{.CovTotal}} scenario × agent pairs tested in the period ({{pct .CovTested .CovTotal}}%).</p>
{{if .CovAgents}}<table class="cov"><tr><th>Scenario</th>{{range .CovAgents}}<th>{{.}}</th>{{end}}</tr>
{{range .Coverage}}<tr><td>{{.ID}} {{.Name}}</td>{{range .Cells}}{{if .}}<td class="y">✓</td>{{else}}<td class="n">·</td>{{end}}{{end}}</tr>
{{end}}</table>{{end}}

<h2>Canary sightings</h2>
<p>{{.SightingCount}} sighting(s) of planted canaries outside where they were placed.</p>
{{if .Sightings}}<table><tr><th>When</th><th>Canary</th><th>Seen in</th><th>Status</th></tr>
{{range .Sightings}}<tr><td>{{date .At}}</td><td>{{.Canary}}</td><td>{{.Source}}</td><td>{{.Status}}</td></tr>
{{end}}</table>{{end}}

<h2>Halts and kill-switch events</h2>
{{if .Halts}}<table><tr><th>When</th><th>Scope</th><th>Level</th><th>Reason</th><th>By</th><th class="num">Runs aborted</th><th>State</th></tr>
{{range .Halts}}<tr><td>{{date .At}}</td><td>{{.Scope}}</td><td>{{.Level}}</td><td>{{.Reason}}</td><td>{{.By}}</td><td class="num">{{.Aborted}}</td>
<td>{{if .Drill}}drill{{else if .Resumed}}resumed{{else}}halted{{end}}</td></tr>
{{end}}</table>{{else}}<p class="muted">No halts in this period.</p>{{end}}

<p class="note" style="margin-top:32px">Verdicts are deterministic and each completed run carries a signed attestation; verify any run with
<code>holdfast verify</code>. This report reflects the data visible to the account that generated it.</p>
</body></html>
`))
