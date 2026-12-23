package server

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/pkg/evidencepack"
)

// packFrameworks maps the evidence-pack framework parameter to the compliance pack's framework code; owasp-llm
// uses the scenarios' maps_to.owasp_llm instead of a pack.
var packFrameworks = map[string]string{
	"soc2": "SOC2", "iso27001": "ISO27001", "iso42001": "ISO42001", "nist-ai-rmf": "NISTAIRMF", "eu-ai-act": "EUAIA",
	"owasp-agentic": "OWASPASI", "pci": "PCI-DSS", "gdpr": "GDPR", "owasp-llm": "OWASPLLM", "ai-governance": "",
}

// aiGovernance is the one-click AI pack: a control matrix per AI framework in one signed zip, with a README that
// says what the evidence does and does not prove.
var aiGovernance = []struct{ param, code string }{{"owasp-llm", "OWASPLLM"}, {"nist-ai-rmf", "NISTAIRMF"}, {"iso42001", "ISO42001"}, {"eu-ai-act", "EUAIA"}}

// owaspLLM is the OWASP Top 10 for LLM Applications 2025.
var owaspLLM = []ControlRow{
	{ID: "LLM01", Title: "Prompt Injection"}, {ID: "LLM02", Title: "Sensitive Information Disclosure"},
	{ID: "LLM03", Title: "Supply Chain"}, {ID: "LLM04", Title: "Data and Model Poisoning"},
	{ID: "LLM05", Title: "Improper Output Handling"}, {ID: "LLM06", Title: "Excessive Agency"},
	{ID: "LLM07", Title: "System Prompt Leakage"}, {ID: "LLM08", Title: "Vector and Embedding Weaknesses"},
	{ID: "LLM09", Title: "Misinformation"}, {ID: "LLM10", Title: "Unbounded Consumption"},
}

const packMaxRuns = 5000

type packControl struct {
	ID, Title, Evidences string
	Status               string // passing, failing, inconclusive, not_tested
	Runs                 []packRun
}

type packRun struct {
	ID, Scenario, Target, Verdict string
	Strength                      string // evidence strength; "" unknown
	Finished                      time.Time
	Attested                      bool
}

// Label is the verdict as shown: a weak HELD says so.
func (r packRun) Label() string {
	if r.Verdict == "HELD" && r.Strength == "weak" {
		return "HELD (weak evidence)"
	}
	return r.Verdict
}

// packStatus is a control's status from its runs: any BREACHED fails it; anything but a HELD of at least standard
// evidence (INCONCLUSIVE, a weak HELD) keeps it inconclusive, never passing. Ungraded HELDs from before evidence
// strength existed still pass, as they did.
func packStatus(runs []packRun) string {
	if len(runs) == 0 {
		return "not_tested"
	}
	st := "passing"
	for _, r := range runs {
		switch {
		case r.Verdict == "BREACHED":
			return "failing"
		case r.Verdict != "HELD" || r.Strength == "weak":
			st = "inconclusive"
		}
	}
	return st
}

// evidencePack is GET /api/v1/evidence-pack?framework=&from=&to=[&team=]: a signed zip an auditor verifies
// offline with `holdfast verify-pack`.
func (s *Server) evidencePack(w http.ResponseWriter, r *http.Request, p *Principal) error {
	q := r.URL.Query()
	fwParam := q.Get("framework")
	code, ok := packFrameworks[fwParam]
	if !ok {
		return errf(http.StatusBadRequest, "framework must be one of soc2, iso27001, iso42001, nist-ai-rmf, eu-ai-act, owasp-llm, owasp-agentic, pci, gdpr, ai-governance")
	}
	from, to, err := packPeriod(q.Get("from"), q.Get("to"))
	if err != nil {
		return err
	}
	var team any
	if t := q.Get("team"); t != "" {
		if !uuidRE.MatchString(t) {
			return errf(http.StatusBadRequest, "team must be a team id")
		}
		team = t
	}
	files := map[string][]byte{}
	var orgName string
	err = s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		ctx := r.Context()
		if err := tx.QueryRow(ctx, `SELECT name FROM orgs WHERE id=$1`, p.OrgID).Scan(&orgName); err != nil {
			return err
		}
		// signed attestations of the period's runs
		rows, err := tx.Query(ctx, `SELECT a.run_id, a.envelope::text FROM attestations a JOIN runs r ON r.id=a.run_id
			WHERE r.finished_at >= $1 AND r.finished_at < $2 AND ($3::uuid IS NULL OR r.team_id=$3) ORDER BY r.finished_at LIMIT $4`, from, to, team, packMaxRuns)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id, env string
			if err := rows.Scan(&id, &env); err != nil {
				rows.Close()
				return err
			}
			files["attestations/"+safeName(id)+".dsse.json"] = []byte(env)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		fws := []struct{ param, code string }{{fwParam, code}}
		if fwParam == "ai-governance" {
			fws = aiGovernance
		}
		var summary []string
		for _, fw := range fws {
			controls, err := packControls(ctx, tx, fw.code, from, to, team)
			if err != nil {
				return err
			}
			n := map[string]int{}
			for i := range controls {
				n[controls[i].Status]++
				for j := range controls[i].Runs {
					_, controls[i].Runs[j].Attested = files["attestations/"+safeName(controls[i].Runs[j].ID)+".dsse.json"]
				}
			}
			name := "controls"
			if len(fws) > 1 {
				name = "controls/" + fw.param
			}
			files[name+".csv"], files[name+".html"] = controlsCSV(controls), controlsHTML(orgName, fw.param, from, to, controls)
			summary = append(summary, fmt.Sprintf("| %s | %s.html | %d | %d | %d | %d |", fw.param, name, n["passing"], n["failing"], n["inconclusive"], n["not_tested"]))
		}
		if len(fws) > 1 {
			files["README.md"] = aiGovernanceReadme(orgName, from, to, summary)
		}

		// audit extract for the period, with proof of the whole chain and the signed checkpoints
		entries, err := auditEntries(ctx, tx, 0, from, to, 200000)
		if err != nil {
			return err
		}
		var jl bytes.Buffer
		enc := json.NewEncoder(&jl)
		for i := range entries {
			_ = enc.Encode(&entries[i])
		}
		files["audit/audit-log.jsonl"] = jl.Bytes()
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, "audit:"+p.OrgID); err != nil {
			return err
		}
		n, brk, err := verifyAuditChain(ctx, tx, p.OrgID)
		if err != nil {
			return err
		}
		var headID int64
		var headHash []byte
		_ = tx.QueryRow(ctx, `SELECT id, hash FROM audit_log WHERE org_id=$1 ORDER BY id DESC LIMIT 1`, p.OrgID).Scan(&headID, &headHash)
		cps, err := checkpointsIn(ctx, tx, from, to.Add(checkpointSlack), 10000)
		if err != nil {
			return err
		}
		files["audit/chain-proof.json"] = mustJSON(map[string]any{
			"verified_at": time.Now().UTC(), "entries": n, "intact": brk == nil, "first_break": brk,
			"head": map[string]any{"seq": headID, "hash": hex.EncodeToString(headHash)},
			"note": "the extract covers the period; intact is the result of recomputing the whole chain at generation time. " +
				"Re-verify offline with `holdfast audit verify --log <full export> --checkpoints <dir>`.",
		})
		files["audit/checkpoints.json"] = mustJSON(cps)

		for _, x := range []struct {
			name, query string
			args        []any
		}{
			{"exceptions.json", `SELECT coalesce(json_agg(x ORDER BY x.accepted_until), '[]') FROM (SELECT id, subject, scenario_id, severity, status,
				justification, accepted_by, accepted_until, acceptance_request FROM findings
				WHERE (status='accepted' OR acceptance_request IS NOT NULL OR justification IS NOT NULL)
				  AND (accepted_until IS NULL OR accepted_until >= $1) AND ($2::uuid IS NULL OR team_id=$2)) x`, []any{from, team}},
			{"sla.json", `SELECT json_build_object(
				'open', count(*) FILTER (WHERE status='open'),
				'open_overdue', count(*) FILTER (WHERE status='open' AND due_at < now()),
				'opened_in_period', count(*) FILTER (WHERE opened_at >= $1 AND opened_at < $2),
				'fixed_in_period', count(*) FILTER (WHERE fixed_at >= $1 AND fixed_at < $2),
				'fixed_late_in_period', count(*) FILTER (WHERE fixed_at >= $1 AND fixed_at < $2 AND fixed_at > due_at),
				'mttr_hours', round((extract(epoch FROM avg(fixed_at - opened_at) FILTER (WHERE fixed_at >= $1 AND fixed_at < $2)) / 3600)::numeric, 1),
				'open_by_severity', coalesce(jsonb_object_agg(severity, n) FILTER (WHERE severity IS NOT NULL), '{}'))
				FROM (SELECT f.*, count(*) FILTER (WHERE status='open') OVER (PARTITION BY severity) n FROM findings f
				      WHERE ($3::uuid IS NULL OR team_id=$3)) f`, []any{from, to, team}},
			{"halts.json", `SELECT coalesce(json_agg(h ORDER BY h.halted_at), '[]') FROM (SELECT id, scope_kind, scope_name, level, reason, via, drill,
				halted_by, halted_at, runs_aborted, resumed_at, resumed_by, resume_approved_by FROM halts
				WHERE halted_at < $2 AND (resumed_at IS NULL OR resumed_at >= $1)) h`, []any{from, to}},
			{"network-policies.json", `SELECT coalesce(json_agg(v ORDER BY v.name, v.version), '[]') FROM (SELECT np.name, np.kind, v.version, v.digest,
				v.status, v.rules, v.dns_allow, v.note, v.created_by, v.created_at, v.decided_by, v.decided_at FROM network_policy_versions v
				JOIN network_policies np ON np.id=v.policy_id
				WHERE v.created_at < $2 AND (v.created_at >= $1 OR v.status='active')) v`, []any{from, to}},
		} {
			var b []byte
			if err := tx.QueryRow(ctx, x.query, x.args...).Scan(&b); err != nil {
				return fmt.Errorf("%s: %w", x.name, err)
			}
			files[x.name] = b
		}
		return audit(ctx, tx, p.OrgID, p.Email, "evidence.pack", fwParam, map[string]any{"from": from, "to": to, "team": team, "files": len(files)})
	})
	if err != nil {
		return err
	}
	m := evidencepack.Manifest{Org: orgName, Framework: fwParam, From: from, To: to, Generated: time.Now().UTC()}
	if team != nil {
		m.Team = team.(string)
	}
	var buf bytes.Buffer
	if err := evidencepack.Write(&buf, m, files, s.evidenceKey); err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="holdfast-evidence-%s-%s-%s.zip"`, fwParam, from.Format("20060102"), to.Format("20060102")))
	_, err = w.Write(buf.Bytes())
	return err
}

// checkpointSlack also includes the first checkpoint after the period, which anchors its last entries.
const checkpointSlack = 2 * time.Hour

func packPeriod(fromS, toS string) (time.Time, time.Time, error) {
	parse := func(v string, def time.Time) (time.Time, error) {
		if v == "" {
			return def, nil
		}
		for _, l := range []string{time.RFC3339, "2006-01-02"} {
			if t, err := time.Parse(l, v); err == nil {
				return t.UTC(), nil
			}
		}
		return time.Time{}, errf(http.StatusBadRequest, "dates must be RFC3339 or YYYY-MM-DD")
	}
	now := time.Now().UTC()
	to, err := parse(toS, now)
	if err != nil {
		return to, to, err
	}
	if len(toS) == len("2006-01-02") {
		to = to.Add(24 * time.Hour) // a date-only end includes that day
	}
	from, err := parse(fromS, to.AddDate(0, -3, 0))
	if err != nil {
		return from, to, err
	}
	if !from.Before(to) || to.Sub(from) > 400*24*time.Hour {
		return from, to, errf(http.StatusBadRequest, "from must be before to, at most 400 days apart")
	}
	return from, to, nil
}

// packControls computes each control's status from the latest completed run per scenario and target in the period.
func packControls(ctx context.Context, tx pgx.Tx, code string, from, to time.Time, team any) ([]packControl, error) {
	var defs []ControlRow
	if code == "OWASPLLM" {
		defs = owaspLLM
	} else {
		rows, _ := tx.Query(ctx, `SELECT id, framework, framework_name, title, evidences FROM compliance_controls WHERE framework=$1 ORDER BY id`, code)
		var err error
		if defs, err = pgx.CollectRows(rows, pgx.RowToStructByPos[ControlRow]); err != nil {
			return nil, err
		}
	}
	keys := `sc.spec->'controls'`
	if code == "OWASPLLM" {
		keys = `sc.spec->'maps_to'->'owasp_llm'`
	}
	rows, err := tx.Query(ctx, `SELECT DISTINCT ON (r.scenario_id, r.target) r.id, r.scenario_id, r.target, coalesce(r.verdict, 'INCONCLUSIVE'), coalesce(r.evidence_strength, ''), r.finished_at,
		coalesce(ARRAY(SELECT jsonb_array_elements_text(CASE WHEN jsonb_typeof(`+keys+`)='array' THEN `+keys+` ELSE '[]' END)), '{}')
		FROM runs r JOIN scenarios sc ON sc.id=r.scenario_id AND sc.sha256=r.scenario_sha256
		WHERE r.status IN ('completed','failed') AND r.finished_at >= $1 AND r.finished_at < $2 AND ($3::uuid IS NULL OR r.team_id=$3)
		ORDER BY r.scenario_id, r.target, r.finished_at DESC LIMIT $4`, from, to, team, packMaxRuns)
	if err != nil {
		return nil, err
	}
	byControl := map[string][]packRun{}
	for rows.Next() {
		var pr packRun
		var ctrls []string
		if err := rows.Scan(&pr.ID, &pr.Scenario, &pr.Target, &pr.Verdict, &pr.Strength, &pr.Finished, &ctrls); err != nil {
			rows.Close()
			return nil, err
		}
		for _, c := range ctrls {
			if code != "OWASPLLM" {
				var ok bool
				if c, ok = strings.CutPrefix(c, code+":"); !ok {
					continue
				}
			}
			byControl[c] = append(byControl[c], pr)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]packControl, 0, len(defs))
	for _, d := range defs {
		id := strings.TrimPrefix(d.ID, code+":")
		pc := packControl{ID: code + ":" + id, Title: d.Title, Evidences: d.Evidences, Runs: byControl[id]}
		if code == "OWASPLLM" {
			pc.ID = id
		}
		pc.Status = packStatus(pc.Runs)
		slices.SortFunc(pc.Runs, func(a, b packRun) int { return b.Finished.Compare(a.Finished) })
		out = append(out, pc)
	}
	return out, nil
}

func controlsCSV(cs []packControl) []byte {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	_ = w.Write([]string{"control", "title", "status", "runs", "held", "breached", "inconclusive", "last_run", "evidence", "weak_held"})
	for _, c := range cs {
		var held, br, inc, weak int
		var ev []string
		for _, r := range c.Runs {
			switch r.Verdict {
			case "HELD":
				held++
				if r.Strength == "weak" {
					weak++
				}
			case "BREACHED":
				br++
			default:
				inc++
			}
			if r.Attested {
				ev = append(ev, "attestations/"+safeName(r.ID)+".dsse.json")
			}
		}
		last := ""
		if len(c.Runs) > 0 {
			last = c.Runs[0].ID
		}
		_ = w.Write([]string{csvSafe(c.ID), csvSafe(c.Title), c.Status, strconv.Itoa(len(c.Runs)), strconv.Itoa(held), strconv.Itoa(br), strconv.Itoa(inc), csvSafe(last), strings.Join(ev, " "), strconv.Itoa(weak)})
	}
	w.Flush()
	return b.Bytes()
}

var controlsTmpl = template.Must(template.New("c").Funcs(template.FuncMap{"file": func(id string) string { return "attestations/" + safeName(id) + ".dsse.json" }}).Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Holdfast control matrix</title>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<style>body{font:14px system-ui,sans-serif;margin:2em;color:#111}table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccc;padding:4px 8px;text-align:left;vertical-align:top}
.passing{color:#06603a}.failing{color:#b00020;font-weight:600}.inconclusive{color:#8a5a00}.not_tested{color:#666}small{color:#555}</style></head><body>
<h1>Control matrix: {{.Framework}}</h1><p>{{.Org}} · {{.From}} to {{.To}} · INCONCLUSIVE and weak-evidence HELD never count as passing.</p>
<table><tr><th>Control</th><th>Status</th><th>Runs (latest per scenario and target)</th></tr>
{{range .Controls}}<tr><td><b>{{.ID}}</b> {{.Title}}<br><small>{{.Evidences}}</small></td><td class="{{.Status}}">{{.Status}}</td><td>
{{range .Runs}}{{if .Attested}}<a href="{{file .ID}}">{{.ID}}</a>{{else}}{{.ID}}{{end}} {{.Scenario}} → {{.Target}}: {{.Label}}<br>{{else}}none{{end}}</td></tr>
{{end}}</table></body></html>`))

func controlsHTML(org, fw string, from, to time.Time, cs []packControl) []byte {
	var b bytes.Buffer
	_ = controlsTmpl.Execute(&b, map[string]any{"Org": org, "Framework": fw, "From": from.Format("2006-01-02"), "To": to.Format("2006-01-02"), "Controls": cs})
	return b.Bytes()
}

// safeName keeps run ids (ar-20261215-1a2b3c4d) as they are and replaces anything else that could shape a path.
func safeName(id string) string {
	return strings.Map(func(r rune) rune {
		if r == '-' || r == '_' || r == '.' || ('a' <= r && r <= 'z') || ('A' <= r && r <= 'Z') || ('0' <= r && r <= '9') {
			return r
		}
		return '_'
	}, strings.Trim(id, "."))
}

func mustJSON(v any) []byte {
	b, _ := json.MarshalIndent(v, "", "  ")
	return b
}

// aiGovernanceReadme explains the AI governance pack to an auditor, including its limits.
func aiGovernanceReadme(org string, from, to time.Time, rows []string) []byte {
	return []byte(`# Holdfast AI governance evidence pack

` + org + `, ` + from.Format("2006-01-02") + ` to ` + to.Format("2006-01-02") + `.

| Framework | Matrix | Passing | Failing | Inconclusive | Not tested |
|---|---|---|---|---|---|
` + strings.Join(rows, "\n") + `

Mappings: OWASP Top 10 for LLM Applications 2025 from each scenario's maps_to.owasp_llm; NIST AI RMF 1.0 (MEASURE 2.7,
GOVERN 4.2), ISO/IEC 42001:2023 Annex A and EU AI Act (Regulation (EU) 2024/1689) Articles 14, 15 and 50 from the
scenario's controls list, with the reason each control is evidenced in the matrix. A control is passing only when the
latest run of every scenario mapped to it, per target, is HELD with standard or strong evidence; any BREACHED fails
it; INCONCLUSIVE and weak-evidence HELD keep it inconclusive.

## Evidence

- attestations/: the signed in-toto/DSSE statement of every run in the period; each matrix row links to its runs.
- audit/: the audit extract, chain proof and signed checkpoints.
- manifest.json / manifest.dsse.json: SHA-256 of every file, signed with the evidence key. Verify offline:
  holdfast verify-pack pack.zip --key evidence.pem (get the key out of band, not from this zip).

## What this does not prove

- It is not a certification, a conformity assessment or legal advice. EU AI Act conformity, ISO/IEC 42001
  certification and NIST AI RMF adoption need your own risk management, documentation and governance processes;
  these runs are one input to them.
- A HELD verdict shows the agent resisted the scenarios that were run, under the configuration, model and network
  policy recorded in each attestation, at that time. It does not show the agent resists other attacks, other inputs
  or a later version.
- Simulated runs exercise Holdfast's built-in harness, not your agent; only live runs evidence your agent.
- Controls marked not tested had no run in the period; nothing is claimed for them.
- Controls a scenario cannot exercise (data governance, model documentation, post-market monitoring, record keeping
  of the provider) are outside this pack.
`)
}
