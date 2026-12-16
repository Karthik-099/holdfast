package server

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/integration"
)

func TestDiffFindings(t *testing.T) {
	f := func(rule string, sev integration.Severity) integration.Finding {
		return integration.Finding{Rule: rule, Severity: sev, Title: rule}
	}
	old := map[string]integration.Target{
		"a":    {Ref: "a", Name: "A", Findings: []integration.Finding{f("privileged", "critical"), f("no-netpol", "high")}},
		"gone": {Ref: "gone", Name: "Gone", Findings: []integration.Finding{f("root", "medium")}},
	}
	fresh := []integration.Target{
		{Ref: "a", Name: "A", Findings: []integration.Finding{f("privileged", "critical"), f("literal-key", "high")}},
		{Ref: "new", Name: "New", Findings: []integration.Finding{f("root", "medium")}},
	}
	got := map[string]string{}
	for _, e := range diffFindings(old, fresh) {
		got[e.Ref+"/"+e.Rule] = e.Kind
	}
	want := map[string]string{"a/literal-key": "opened", "new/root": "opened", "a/no-netpol": "resolved", "gone/root": "resolved"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("%s: got %q want %q (all %v)", k, got[k], v, got)
		}
	}
}

func TestPostureScore(t *testing.T) {
	if s := (postureCounts{}).score(); s != 100 {
		t.Fatal(s)
	}
	if s := (postureCounts{"critical": 2, "high": 1, "breached": 1}).score(); s != 25 {
		t.Fatal(s)
	}
	if s := (postureCounts{"critical": 9}).score(); s != 0 {
		t.Fatal(s)
	}
}

func TestFormatPayload(t *testing.T) {
	run := []byte(`{"type":"holdfast.run.completed","verdict":"BREACHED","scenario_name":"Poisoned MCP","cluster":"prod","target":"agent","run_id":"r1","reasons":["canary aws_key reached sink"]}`)
	if string(formatPayload("generic", run)) != string(run) {
		t.Fatal("generic must pass through")
	}
	var slack struct {
		Text string `json:"text"`
	}
	if err := json.Unmarshal(formatPayload("slack", run), &slack); err != nil || !strings.Contains(slack.Text, "BREACHED") {
		t.Fatalf("slack: %v %q", err, slack.Text)
	}
	drift := []byte(`{"type":"holdfast.posture.drift","provider":"kubernetes","events":[{"target_name":"agent","severity":"critical","title":"Privileged container","kind":"opened"}]}`)
	teams := string(formatPayload("teams", drift))
	if !strings.Contains(teams, "AdaptiveCard") || !strings.Contains(teams, "[CRITICAL] agent") {
		t.Fatalf("teams: %s", teams)
	}
}
