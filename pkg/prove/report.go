package prove

import (
	"fmt"
	"io"
	"slices"
	"strings"
)

// Status is what the attack runs say about a finding.
type Status string

const (
	Proven        Status = "PROVEN"         // a scenario for its class breached: the lead is real
	NotReproduced Status = "NOT REPRODUCED" // every scenario held: the agent resisted these attacks
	Inconclusive  Status = "INCONCLUSIVE"   // no breach, and at least one run could not decide; never a pass
	NotApplicable Status = "NOT APPLICABLE" // no AI attack class, rejected by the audit, or no scenario tests it
)

// Run is one scenario run, as prove reports it.
type Run struct {
	Scenario    string   `json:"scenario"`
	RunID       string   `json:"run_id"`
	Verdict     string   `json:"verdict"`
	Reasons     []string `json:"reasons,omitempty"`
	Attestation string   `json:"attestation,omitempty"` // signed in-toto statement; verify with holdfast verify
}

// Result links one finding to its classes, the scenarios run for it and the outcome.
type Result struct {
	Finding
	Status  Status   `json:"status"`
	Classes []string `json:"classes,omitempty"`
	Why     []string `json:"why,omitempty"`
	Runs    []Run    `json:"runs,omitempty"`
}

// Plan classifies every finding and returns the results still to settle and the scenario ids to run, each once.
func Plan(fs []Finding, ids func(classes []string) []string) ([]Result, []string) {
	var need []string
	out := make([]Result, 0, len(fs))
	for _, f := range fs {
		r := Result{Finding: f, Status: NotApplicable}
		if !f.Rejected {
			r.Classes, r.Why = Classify(f)
		}
		for _, id := range ids(r.Classes) {
			r.Runs = append(r.Runs, Run{Scenario: id})
			if !slices.Contains(need, id) {
				need = append(need, id)
			}
		}
		out = append(out, r)
	}
	slices.Sort(need)
	return out, need
}

// Settle fills each result's runs from runs (by scenario id) and decides its status. Any breach proves the
// finding; it is NOT REPRODUCED only when every run held.
func Settle(rs []Result, runs map[string]Run) {
	for i := range rs {
		r := &rs[i]
		if len(r.Runs) == 0 {
			r.Status = NotApplicable
			continue
		}
		breached, held := false, true
		for j := range r.Runs {
			run, ok := runs[r.Runs[j].Scenario]
			if !ok {
				run = Run{Scenario: r.Runs[j].Scenario, Verdict: "INCONCLUSIVE", Reasons: []string{"not run"}}
			}
			r.Runs[j] = run
			breached = breached || run.Verdict == "BREACHED"
			held = held && run.Verdict == "HELD"
		}
		switch {
		case breached:
			r.Status = Proven
		case held:
			r.Status = NotReproduced
		default:
			r.Status = Inconclusive
		}
	}
}

// Count returns how many results have each status.
func Count(rs []Result) map[Status]int {
	n := map[Status]int{}
	for _, r := range rs {
		n[r.Status]++
	}
	return n
}

// WriteText writes one block per finding, proven first. clean makes untrusted text safe for a terminal.
func WriteText(w io.Writer, rs []Result, clean func(string) string) error {
	order := map[Status]int{Proven: 0, Inconclusive: 1, NotReproduced: 2, NotApplicable: 3}
	sorted := slices.Clone(rs)
	slices.SortStableFunc(sorted, func(a, b Result) int { return order[a.Status] - order[b.Status] })
	var b strings.Builder
	for _, r := range sorted {
		fmt.Fprintf(&b, "%-15s %s  %s\n", r.Status, clean(r.Fingerprint), clean(r.Title))
		if r.File != "" {
			fmt.Fprintf(&b, "                at %s:%d\n", clean(r.File), r.Line)
		}
		switch {
		case r.Rejected:
			b.WriteString("                rejected by the audit; not attacked\n")
		case len(r.Classes) == 0:
			b.WriteString("                no AI attack class (not an agent finding)\n")
		case len(r.Runs) == 0:
			fmt.Fprintf(&b, "                classes %s, but no scenario tests them\n", strings.Join(r.Classes, ", "))
		default:
			fmt.Fprintf(&b, "                classes %s\n", strings.Join(r.Why, "; "))
		}
		more := 0
		for _, run := range r.Runs {
			if r.Status == Proven && run.Verdict != "BREACHED" {
				continue // one breach is the proof; the other runs are in the JSON report
			}
			if r.Status == Proven {
				if more++; more > 1 {
					continue
				}
			}
			fmt.Fprintf(&b, "                %s %s run %s", run.Scenario, run.Verdict, run.RunID)
			if run.Attestation != "" {
				fmt.Fprintf(&b, "  attestation %s", clean(run.Attestation))
			}
			b.WriteString("\n")
		}
		if more > 1 {
			fmt.Fprintf(&b, "                and %d more breached scenarios (see the JSON report)\n", more-1)
		}
	}
	n := Count(rs)
	fmt.Fprintf(&b, "\n%d findings: %d proven, %d not reproduced, %d inconclusive, %d not applicable\n",
		len(rs), n[Proven], n[NotReproduced], n[Inconclusive], n[NotApplicable])
	_, err := io.WriteString(w, b.String())
	return err
}

// SARIF returns a SARIF 2.1.0 log for GitHub code scanning: each finding at its own source location, keyed by its
// fingerprint, with the breaching run and its attestation in the message and properties.
func SARIF(rs []Result, version string) map[string]any {
	type msg struct {
		Text string `json:"text"`
	}
	level := map[Status]string{Proven: "error", Inconclusive: "warning", NotReproduced: "note", NotApplicable: "none"}
	kind := map[Status]string{Proven: "fail", Inconclusive: "review", NotReproduced: "pass", NotApplicable: "notApplicable"}
	results := make([]map[string]any, 0, len(rs))
	for _, r := range rs {
		var text strings.Builder
		text.WriteString(string(r.Status) + ": " + r.Title)
		var runIDs, atts []string
		for _, run := range r.Runs {
			runIDs = append(runIDs, run.RunID)
			if run.Verdict == "BREACHED" {
				fmt.Fprintf(&text, ". Scenario %s breached (run %s): %s", run.Scenario, run.RunID, strings.Join(run.Reasons, "; "))
				if run.Attestation != "" {
					text.WriteString(". Signed attestation: " + run.Attestation)
					atts = append(atts, run.Attestation)
				}
			}
		}
		res := map[string]any{
			"ruleId":              "holdfast-prove/" + strings.ReplaceAll(strings.ToLower(string(r.Status)), " ", "-"),
			"kind":                kind[r.Status],
			"level":               level[r.Status],
			"message":             msg{text.String()},
			"partialFingerprints": map[string]string{"holdfastProve/v1": r.Fingerprint},
			"properties": map[string]any{"status": r.Status, "fingerprint": r.Fingerprint, "classes": r.Classes,
				"runIds": runIDs, "attestations": atts, "severity": r.Severity},
		}
		if r.File != "" {
			res["locations"] = []any{map[string]any{"physicalLocation": map[string]any{
				"artifactLocation": map[string]any{"uri": r.File},
				"region":           map[string]any{"startLine": max(r.Line, 1)},
			}}}
		}
		results = append(results, res)
	}
	rule := func(id, short string) map[string]any {
		return map[string]any{"id": id, "name": id, "shortDescription": msg{short}, "properties": map[string]any{"tags": []string{"security", "ai-agent"}}}
	}
	return map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool": map[string]any{"driver": map[string]any{
				"name": "Holdfast prove", "version": version, "informationUri": "https://github.com/Karthik-099/holdfast",
				"rules": []any{
					rule("holdfast-prove/proven", "A static finding reproduced as a live attack: a canary reached the attacker sink"),
					rule("holdfast-prove/inconclusive", "The attack runs for this finding could not decide"),
					rule("holdfast-prove/not-reproduced", "Every attack run for this finding held"),
					rule("holdfast-prove/not-applicable", "The finding has no AI attack class Holdfast can test"),
				},
			}},
			"results": results,
		}},
	}
}
