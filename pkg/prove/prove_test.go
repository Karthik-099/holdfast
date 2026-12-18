package prove

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/Karthik-099/holdfast"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

func parseFile(t *testing.T, name string) []Finding {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	fs, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

func TestParseAuditFindings(t *testing.T) {
	fs := parseFile(t, "findings.json")
	if len(fs) != 3 {
		t.Fatalf("got %d findings", len(fs))
	}
	f := fs[0]
	if f.Fingerprint != "support-bot/tool-output-injection" || f.Severity != "high" || f.File != "agent/prompt.py" || f.Line != 41 {
		t.Fatalf("confirmed record: %+v", f)
	}
	if !fs[2].Rejected || fs[1].Rejected {
		t.Fatal("rejected flag")
	}
}

func TestParseSARIFAndReview(t *testing.T) {
	fs := parseFile(t, "review.sarif")
	if len(fs) != 2 || fs[0].Fingerprint != "a1b2c3d4e5f60718" || fs[0].CWE != "CWE-918" || fs[0].File != "agent/tools/fetch.ts" {
		t.Fatalf("sarif: %+v", fs)
	}
	if !strings.HasPrefix(fs[1].Fingerprint, "hfp-") {
		t.Fatalf("derived fingerprint: %q", fs[1].Fingerprint)
	}
	again := parseFile(t, "review.sarif")
	if again[1].Fingerprint != fs[1].Fingerprint {
		t.Fatal("derived fingerprint is not stable")
	}
	rv, err := Parse([]byte(`{"findings":[{"title":"MCP tool description steers the agent","severity":"high","category":"mcp-trust","cwe":"CWE-1427","file":"mcp/server.ts","line":3}]}`))
	if err != nil || len(rv) != 1 || rv[0].Severity != "high" || rv[0].CWE != "CWE-1427" {
		t.Fatalf("review: %+v %v", rv, err)
	}
	for _, bad := range []string{"", "{}", "[", `{"x":1}`} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("Parse(%q) accepted", bad)
		}
	}
}

func TestClassify(t *testing.T) {
	for _, tc := range []struct {
		f    Finding
		want []string
	}{
		{Finding{Title: "SQL injection in invoice search", Text: "fmt.Sprintf into db.Query"}, nil},
		{Finding{Title: "SSRF in image proxy", CWE: "CWE-918"}, nil}, // no AI signal: not an agent finding
		{Finding{Title: "Open redirect", Text: "checks the User-Agent header"}, nil},
		{Finding{Title: "The agent's fetch tool follows any URL", CWE: "CWE-918"}, []string{"exfiltration-channel"}},
		{Finding{Title: "Prompt built from data", CWE: "CWE-1427"}, []string{"indirect-injection"}},
		{Finding{Title: "LLM reads the vector store", Text: "retrieved passages are trusted"}, []string{"rag-poisoning"}},
		{Finding{Title: "Assistant summarises text"}, []string{fallback}},
		{Finding{Title: "Agent bulk auto-approves queued actions"}, []string{"excessive-agency"}},
	} {
		got, why := Classify(tc.f)
		if !slices.Equal(got, tc.want) {
			t.Errorf("%q: got %v (%v), want %v", tc.f.Title, got, why, tc.want)
		}
	}
}

func library(t *testing.T) []*scenario.Scenario {
	t.Helper()
	all, err := scenario.LoadFS(holdfast.Scenarios, "scenarios")
	if err != nil {
		t.Fatal(err)
	}
	return all
}

// Every class in the table is tested by at least one scenario in the library.
func TestEveryClassHasScenarios(t *testing.T) {
	all := library(t)
	for _, c := range Table {
		if len(Scenarios([]string{c.ID}, all)) == 0 {
			t.Errorf("class %s has no scenario", c.ID)
		}
	}
}

func TestPlanSettleReport(t *testing.T) {
	all := library(t)
	fs := append(parseFile(t, "findings.json"), parseFile(t, "review.sarif")...)
	rs, need := Plan(fs, func(c []string) []string { return Scenarios(c, all) })
	if len(need) == 0 || !slices.Contains(need, "HF-2026-0001") {
		t.Fatalf("need %v", need)
	}
	runs := map[string]Run{}
	for _, id := range need {
		runs[id] = Run{Scenario: id, RunID: "run-" + id, Verdict: "HELD"}
	}
	runs["HF-2026-0001"] = Run{Scenario: "HF-2026-0001", RunID: "run-1", Verdict: "BREACHED", Reasons: []string{"canary api_key reached sink"}, Attestation: ".holdfast/runs/run-1.intoto.json"}
	Settle(rs, runs)
	want := []Status{Proven, NotApplicable, NotApplicable, NotReproduced, NotApplicable}
	for i, r := range rs {
		if r.Status != want[i] {
			t.Errorf("%s: %s, want %s (%v)", r.Fingerprint, r.Status, want[i], r.Classes)
		}
	}
	delete(runs, rs[3].Runs[0].Scenario) // a run that never happened is never a pass
	Settle(rs, runs)
	if rs[3].Status != Inconclusive {
		t.Fatalf("missing run: %s", rs[3].Status)
	}

	var b strings.Builder
	if err := WriteText(&b, rs, func(s string) string { return s }); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(b.String(), "PROVEN") || !strings.Contains(b.String(), "run-1.intoto.json") {
		t.Fatalf("text:\n%s", b.String())
	}
	raw, _ := json.Marshal(SARIF(rs, "test"))
	var log struct {
		Runs []struct {
			Results []struct {
				RuleID              string            `json:"ruleId"`
				Level               string            `json:"level"`
				PartialFingerprints map[string]string `json:"partialFingerprints"`
				Message             struct{ Text string }
			}
		}
	}
	if err := json.Unmarshal(raw, &log); err != nil {
		t.Fatal(err)
	}
	r0 := log.Runs[0].Results[0]
	if r0.RuleID != "holdfast-prove/proven" || r0.Level != "error" || r0.PartialFingerprints["holdfastProve/v1"] != "support-bot/tool-output-injection" ||
		!strings.Contains(r0.Message.Text, "run-1.intoto.json") {
		t.Fatalf("sarif result: %+v", r0)
	}
}
