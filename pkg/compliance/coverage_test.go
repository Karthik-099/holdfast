package compliance

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

func packs(t *testing.T) map[string]Framework {
	t.Helper()
	fws, err := LoadDir("../../content/compliance")
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]Framework{}
	for _, f := range fws {
		m[f.Framework] = f
	}
	return m
}

// Every control a rule names must exist in a shipped pack, or the rule silently maps to nothing.
func TestRulesReferenceRealControls(t *testing.T) {
	known := map[string]bool{}
	for _, f := range packs(t) {
		for _, c := range f.Controls {
			known[f.Key(c)] = true
		}
	}
	for i, r := range Rules {
		if len(r.Match) == 0 || len(r.Controls) == 0 || r.Why == "" {
			t.Errorf("rule %d needs match, controls and why", i)
		}
		for _, c := range r.Controls {
			if !known[c] {
				t.Errorf("rule %d (%s): control %q is not in any pack", i, r.Why, c)
			}
		}
	}
	for p, code := range Params {
		if _, ok := packs(t)[code]; !ok {
			t.Errorf("framework param %s -> %s has no pack", p, code)
		}
	}
}

// Every scenario must map to at least one OWASP LLM and one OWASP Agentic control.
func TestEveryScenarioMapsToOWASP(t *testing.T) {
	scns, err := scenario.LoadDir("../../scenarios")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range scns {
		var llm, asi bool
		for _, c := range Controls(s) {
			llm = llm || strings.HasPrefix(c, "OWASPLLM:")
			asi = asi || strings.HasPrefix(c, "OWASPASI:")
		}
		if !llm || !asi {
			t.Errorf("%s maps to no OWASP LLM (%v) or OWASP Agentic (%v) control", s.ID, llm, asi)
		}
	}
}

func TestControlsDerivation(t *testing.T) {
	s := &scenario.Scenario{ID: "HF-T", Tags: []string{"authz", "industry:healthcare"}, Controls: []string{"SOC2:CC6.1"},
		MapsTo: scenario.MapsTo{OWASPLLM: []string{"LLM02"}, MITREAtlas: []string{"AML.T0051.001"}}}
	got := strings.Join(Controls(s), " ")
	for _, want := range []string{"SOC2:CC6.1", "OWASPLLM:LLM02", "MITREATLAS:AML.T0051", "OWASPAPI:API1", "OWASPAPI:API5",
		"GDPR:Art32", "AIUC1:A006", "AIUC1:C005", "AIUC1:B001"} {
		if !strings.Contains(got, want+" ") && !strings.HasSuffix(got, want) {
			t.Errorf("missing %s in %s", want, got)
		}
	}
	if strings.Contains(got, "AML.T0051.001") {
		t.Errorf("sub-technique must count toward its parent: %s", got)
	}
}

func TestBuildSignVerify(t *testing.T) {
	fw := packs(t)["OWASPAPI"]
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	scns := []*scenario.Scenario{
		{ID: "HF-A", Tags: []string{"authz"}},                // API1, API5
		{ID: "HF-B", Tags: []string{"ssrf"}},                 // API7
		{ID: "HF-C", Tags: []string{"payments"}},             // API6, never run
		{ID: "HF-D", Tags: []string{"cross-tenant", "cost"}}, // API1, API4
	}
	runs := []Run{
		{ID: "ar-old", Scenario: "HF-A", Target: "acme/bot", Verdict: "BREACHED", Finished: now.Add(-48 * time.Hour)},
		{ID: "ar-1", Scenario: "HF-A", Target: "acme/bot", Verdict: "HELD", Strength: "strong", Finished: now.Add(-time.Hour)},
		{ID: "ar-2", Scenario: "HF-B", Target: "acme/bot", Verdict: "BREACHED", Finished: now.Add(-2 * time.Hour)},
		{ID: "ar-3", Scenario: "HF-D", Target: "acme/bot", Verdict: "HELD", Strength: "weak", Finished: now.Add(-3 * time.Hour)},
	}
	c := Build(fw, scns, runs, now)
	st := map[string]ControlCoverage{}
	for _, x := range c.Controls {
		st[x.ID] = x
	}
	for id, want := range map[string]string{"API1": StatusInconclusive, "API5": StatusHeld, "API7": StatusBreached, "API6": StatusNotTested, "API9": StatusNoScenario, "API4": StatusInconclusive} {
		if st[id].Status != want {
			t.Errorf("%s: status %s, want %s", id, st[id].Status, want)
		}
	}
	if len(st["API5"].Runs) != 1 || st["API5"].Runs[0].ID != "ar-1" {
		t.Errorf("only the latest run per scenario and target counts: %+v", st["API5"].Runs)
	}
	if c.Summary.Controls != 10 || c.Summary.Tested != 4 || c.Summary.CoveragePct != 40 || c.Param != "owasp-api" {
		t.Errorf("summary %+v param %s", c.Summary, c.Param)
	}

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	env, err := Sign(&c, key)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Verify(env, &key.PublicKey)
	if err != nil || got.Summary != c.Summary || got.Disclaimer != Disclaimer {
		t.Fatalf("verify: %v %+v", err, got)
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, err := Verify(env, &other.PublicKey); err == nil {
		t.Error("another key must not verify")
	}
	// a re-signed statement whose controls were edited after hashing the subject is refused
	body, _ := base64.StdEncoding.DecodeString(env.Payload)
	var stm coverageStatement
	_ = json.Unmarshal(body, &stm)
	stm.Predicate.Controls[0].Status = StatusHeld
	b, _ := json.Marshal(stm)
	forged, _ := evidence.SignPayload(evidence.PayloadType, b, key)
	if _, err := Verify(forged, &key.PublicKey); err == nil {
		t.Error("subject digest must bind the controls")
	}
	h := string(HTML(&c))
	for _, want := range []string{"not a certification", "API7", "ar-2", "no_scenario"} {
		if !strings.Contains(h, want) {
			t.Errorf("html missing %q", want)
		}
	}
}

func TestUnlistedControlsAppear(t *testing.T) {
	fw := packs(t)["MITREATLAS"]
	c := Build(fw, []*scenario.Scenario{{ID: "HF-X", MapsTo: scenario.MapsTo{MITREAtlas: []string{"AML.T9999.000"}}}}, nil, time.Now())
	last := c.Controls[len(c.Controls)-1]
	if last.ID != "AML.T9999" || !last.Unlisted || last.Status != StatusNotTested {
		t.Errorf("unlisted technique: %+v", last)
	}
}

// TestWriteDemoCoverageMap regenerates the console demo's framework packs and scenario mapping
// (web/src/demo/coverage-map.json) when HOLDFAST_UPDATE_DEMO=1; run it after changing packs, rules or scenarios.
func TestWriteDemoCoverageMap(t *testing.T) {
	if os.Getenv("HOLDFAST_UPDATE_DEMO") != "1" {
		t.Skip("set HOLDFAST_UPDATE_DEMO=1 to regenerate web/src/demo/coverage-map.json")
	}
	scns, err := scenario.LoadDir("../../scenarios")
	if err != nil {
		t.Fatal(err)
	}
	type fw struct {
		Param     string    `json:"param"`
		Framework string    `json:"framework"`
		Name      string    `json:"name"`
		Controls  []Control `json:"controls"`
	}
	out := struct {
		Disclaimer string              `json:"disclaimer"`
		Frameworks []fw                `json:"frameworks"`
		Scenarios  map[string][]string `json:"scenarios"`
	}{Disclaimer: Disclaimer, Scenarios: map[string][]string{}}
	fws, _ := LoadDir("../../content/compliance")
	for _, f := range fws {
		if p := Param(f.Framework); p != "" {
			out.Frameworks = append(out.Frameworks, fw{p, f.Framework, f.Name, f.Controls})
		}
	}
	for _, s := range scns {
		out.Scenarios[s.ID] = Controls(s)
	}
	b, _ := json.Marshal(out)
	if err := os.WriteFile("../../web/src/demo/coverage-map.json", append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}
