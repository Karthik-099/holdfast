package compliance

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"slices"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

// CoveragePredicateType is a signed control coverage report: for one framework, every control, the scenarios that
// test it and their latest verdicts.
const CoveragePredicateType = "https://holdfast.dev/attestation/control-coverage/v1"

// Disclaimer goes on every coverage report, in every format.
const Disclaimer = "Technical test results only, not a certification, audit opinion or legal assessment. A control is " +
	"HELD when the latest run of every scenario mapped to it held with at least standard evidence; controls no attack " +
	"test can evidence (policies, accountability) stay untested by design."

// Control statuses, worst first.
const (
	StatusBreached     = "BREACHED"
	StatusInconclusive = "INCONCLUSIVE"
	StatusHeld         = "HELD"
	StatusNotTested    = "NOT_TESTED"  // scenarios map to the control, none has run
	StatusNoScenario   = "NO_SCENARIO" // no scenario maps to the control: a gap in what Holdfast can test
)

// Run is one attack run's latest verdict for a scenario and target. Evidence is where its signed attestation is.
type Run struct {
	ID       string    `json:"run_id"`
	Scenario string    `json:"scenario_id"`
	Target   string    `json:"target"`
	Verdict  string    `json:"verdict"`
	Strength string    `json:"evidence_strength,omitempty"`
	Finished time.Time `json:"finished_at"`
	Evidence string    `json:"evidence,omitempty"`
}

type ControlCoverage struct {
	ID        string   `json:"id"`
	Title     string   `json:"title"`
	Evidences string   `json:"evidences"`
	Status    string   `json:"status"`
	Scenarios []string `json:"scenarios"`
	Runs      []Run    `json:"runs"`
	// Unlisted controls are cited by scenarios but not defined in the shipped pack (e.g. a newer ATLAS technique).
	Unlisted bool `json:"unlisted,omitempty"`
}

type Summary struct {
	Controls     int `json:"controls"`
	Tested       int `json:"tested"` // controls with at least one run
	Held         int `json:"held"`
	Breached     int `json:"breached"`
	Inconclusive int `json:"inconclusive"`
	NotTested    int `json:"not_tested"`
	NoScenario   int `json:"no_scenario"`
	CoveragePct  int `json:"coverage_pct"` // Tested / Controls
}

type Coverage struct {
	Framework  string            `json:"framework"` // pack code, e.g. OWASPASI
	Param      string            `json:"param"`     // URL name, e.g. owasp-agentic
	Name       string            `json:"name"`
	Org        string            `json:"org,omitempty"`
	Generated  time.Time         `json:"generated"`
	Disclaimer string            `json:"disclaimer"`
	Summary    Summary           `json:"summary"`
	Controls   []ControlCoverage `json:"controls"`
}

// Status is a control's status from its runs: any BREACHED fails it; INCONCLUSIVE or a weak HELD keeps it
// inconclusive, never HELD.
func Status(scenarios int, runs []Run) string {
	switch {
	case len(runs) == 0 && scenarios == 0:
		return StatusNoScenario
	case len(runs) == 0:
		return StatusNotTested
	}
	st := StatusHeld
	for _, r := range runs {
		switch {
		case r.Verdict == "BREACHED":
			return StatusBreached
		case r.Verdict != "HELD" || r.Strength == evidence.StrengthWeak:
			st = StatusInconclusive
		}
	}
	return st
}

// Build computes the coverage of one framework from the scenario catalogue and runs. Only the latest run per
// scenario and target counts.
func Build(fw Framework, scns []*scenario.Scenario, runs []Run, now time.Time) Coverage {
	latest := map[[2]string]Run{}
	for _, r := range runs {
		k := [2]string{r.Scenario, r.Target}
		if cur, ok := latest[k]; !ok || r.Finished.After(cur.Finished) {
			latest[k] = r
		}
	}
	byScenario := map[string][]Run{}
	for _, r := range latest {
		byScenario[r.Scenario] = append(byScenario[r.Scenario], r)
	}
	scnsByControl := map[string][]string{}
	for _, s := range scns {
		for _, k := range Controls(s) {
			if id, ok := strings.CutPrefix(k, fw.Framework+":"); ok {
				scnsByControl[id] = append(scnsByControl[id], s.ID)
			}
		}
	}
	defs := slices.Clone(fw.Controls)
	listed := map[string]bool{}
	for _, c := range defs {
		listed[c.ID] = true
	}
	var extra []string
	for id := range scnsByControl {
		if !listed[id] {
			extra = append(extra, id)
		}
	}
	slices.Sort(extra)
	for _, id := range extra {
		defs = append(defs, Control{ID: id, Title: id, Evidences: "Cited by scenarios; not defined in the shipped pack."})
	}
	c := Coverage{Framework: fw.Framework, Param: Param(fw.Framework), Name: fw.Name, Generated: now.UTC(), Disclaimer: Disclaimer}
	for _, d := range defs {
		sc := scnsByControl[d.ID]
		slices.Sort(sc)
		sc = slices.Compact(sc)
		cc := ControlCoverage{ID: d.ID, Title: d.Title, Evidences: d.Evidences, Scenarios: sc, Runs: []Run{}, Unlisted: !listed[d.ID]}
		if cc.Scenarios == nil {
			cc.Scenarios = []string{}
		}
		for _, s := range sc {
			cc.Runs = append(cc.Runs, byScenario[s]...)
		}
		slices.SortFunc(cc.Runs, func(a, b Run) int {
			if n := b.Finished.Compare(a.Finished); n != 0 {
				return n
			}
			return strings.Compare(a.ID, b.ID)
		})
		cc.Status = Status(len(sc), cc.Runs)
		c.Controls = append(c.Controls, cc)
		c.Summary.Controls++
		if len(cc.Runs) > 0 {
			c.Summary.Tested++
		}
		switch cc.Status {
		case StatusHeld:
			c.Summary.Held++
		case StatusBreached:
			c.Summary.Breached++
		case StatusInconclusive:
			c.Summary.Inconclusive++
		case StatusNotTested:
			c.Summary.NotTested++
		default:
			c.Summary.NoScenario++
		}
	}
	if c.Summary.Controls > 0 {
		c.Summary.CoveragePct = c.Summary.Tested * 100 / c.Summary.Controls
	}
	return c
}

type coverageStatement struct {
	Type          string             `json:"_type"`
	Subject       []evidence.Subject `json:"subject"`
	PredicateType string             `json:"predicateType"`
	Predicate     Coverage           `json:"predicate"`
}

// subject binds the statement to the framework and the exact control results it reports.
func (c *Coverage) subject() evidence.Subject {
	b, _ := json.Marshal(c.Controls)
	h := sha256.Sum256(b)
	return evidence.Subject{Name: "framework:" + c.Framework, Digest: map[string]string{"sha256": hex.EncodeToString(h[:])}}
}

// Sign signs a coverage report as an in-toto statement in a DSSE envelope, the same format as run attestations.
func Sign(c *Coverage, key crypto.Signer) (*evidence.Envelope, error) {
	body, err := json.Marshal(coverageStatement{evidence.StatementType, []evidence.Subject{c.subject()}, CoveragePredicateType, *c})
	if err != nil {
		return nil, err
	}
	return evidence.SignPayload(evidence.PayloadType, body, key)
}

// Verify checks a signed coverage report and returns it; any other statement, or a subject that does not match the
// controls it carries, is refused.
func Verify(env *evidence.Envelope, pub *ecdsa.PublicKey) (*Coverage, error) {
	body, err := evidence.VerifyPayload(env, evidence.PayloadType, pub)
	if err != nil {
		return nil, err
	}
	var st coverageStatement
	if err := json.Unmarshal(body, &st); err != nil {
		return nil, err
	}
	if st.Type != evidence.StatementType || st.PredicateType != CoveragePredicateType {
		return nil, fmt.Errorf("statement %q / predicate %q is not a Holdfast coverage report", st.Type, st.PredicateType)
	}
	want := st.Predicate.subject()
	if len(st.Subject) != 1 || st.Subject[0].Name != want.Name || st.Subject[0].Digest["sha256"] != want.Digest["sha256"] {
		return nil, errors.New("coverage report subject does not match its controls")
	}
	return &st.Predicate, nil
}

var coverageTmpl = template.Must(template.New("c").Funcs(template.FuncMap{"lower": strings.ToLower}).Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>{{.Name}} coverage · Holdfast</title>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<style>body{font:14px system-ui,sans-serif;margin:2em;color:#111;max-width:1100px}h1{margin-bottom:4px}
.note{background:#fff8e1;border:1px solid #e6c200;padding:8px 12px;border-radius:6px;margin:12px 0}
.sum span{display:inline-block;margin-right:16px}table{border-collapse:collapse;width:100%;margin-top:12px}
td,th{border:1px solid #ccc;padding:5px 8px;text-align:left;vertical-align:top}th{background:#f4f4f4}
.st{font-weight:600;white-space:nowrap}.breached{color:#b00020}.held{color:#06603a}.inconclusive{color:#8a5a00}
.not_tested{color:#555}.no_scenario{color:#555;background:#f7f7f7}tr.gap td{background:#fafafa}small{color:#555}
@media print{body{margin:0}a{color:inherit}}</style></head><body>
<h1>{{.Name}}: control coverage</h1>
<div>{{if .Org}}{{.Org}} · {{end}}generated {{.Generated.Format "2006-01-02 15:04 UTC"}}</div>
<div class="note"><b>Disclaimer.</b> {{.Disclaimer}}</div>
<div class="sum"><span><b>{{.Summary.CoveragePct}}%</b> of controls tested</span><span class="held">{{.Summary.Held}} held</span>
<span class="breached">{{.Summary.Breached}} breached</span><span class="inconclusive">{{.Summary.Inconclusive}} inconclusive</span>
<span class="not_tested">{{.Summary.NotTested}} not run</span><span class="no_scenario">{{.Summary.NoScenario}} no scenario</span></div>
<table><tr><th>Control</th><th>Status</th><th>Scenarios</th><th>Latest runs (evidence)</th></tr>
{{range .Controls}}<tr{{if not .Runs}} class="gap"{{end}}><td><b>{{.ID}}</b> {{if ne .Title .ID}}{{.Title}}{{end}}<br><small>{{.Evidences}}</small></td>
<td class="st {{lower .Status}}">{{.Status}}</td><td>{{range .Scenarios}}{{.}}<br>{{else}}<small>none</small>{{end}}</td>
<td>{{range .Runs}}{{if .Evidence}}<a href="{{.Evidence}}">{{.ID}}</a>{{else}}{{.ID}}{{end}} {{.Scenario}} → {{.Target}}: {{.Verdict}}{{if eq .Strength "weak"}} (weak evidence){{end}}<br>{{else}}<small>—</small>{{end}}</td></tr>
{{end}}</table>
<p><small>Verify the signed version (DSSE, predicate {{.PredicateType}}) with <code>holdfast verify coverage.dsse.json --key signing.key.pub</code>.</small></p>
</body></html>`))

// HTML renders a self-contained, print-ready report (save as PDF from the browser).
func HTML(c *Coverage) []byte {
	var b bytes.Buffer
	_ = coverageTmpl.Execute(&b, struct {
		*Coverage
		PredicateType string
	}{c, CoveragePredicateType})
	return b.Bytes()
}
