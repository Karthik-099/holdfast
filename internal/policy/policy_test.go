package policy

import (
	"strings"
	"testing"
	"time"
)

func input() *Input {
	in := &Input{}
	in.Actor.ID, in.Actor.Roles, in.Actor.Team = "amy@acme.test", []string{"approver"}, []string{"payments"}
	in.Agent.ID, in.Agent.Environment, in.Agent.Team = "a1", "production", "payments"
	in.Scenario.ID, in.Scenario.Severity, in.Scenario.Tags = "HF-1", "critical", []string{"mcp", "exfil"}
	in.Run.Live, in.Run.Egress = true, []string{"api.example.com"}
	in.SetTime(time.Date(2026, 12, 19, 14, 0, 0, 0, time.UTC)) // a Saturday
	return in
}

func mustParse(t *testing.T, src, mode string) *Policy {
	t.Helper()
	p, errs := Parse(src)
	if errs != nil {
		t.Fatalf("parse: %v", errs)
	}
	p.Name, p.Version, p.Mode = "p", 1, mode
	return p
}

func TestTemplateParsesAndDecides(t *testing.T) {
	p := mustParse(t, Template, "enforce")
	d := Evaluate([]*Policy{p}, input())
	if d.Decision != "deny" || d.Denied() == nil || d.Denied().Rule != "payments-max-high" {
		t.Fatalf("payments critical: %+v", d)
	}
	in := input()
	in.Agent.Team = "search"
	d = Evaluate([]*Policy{p}, in)
	if d.Decision != "require" || d.Require.Approvals != 2 || !d.Require.Sandbox || d.Require.ChangeRef {
		t.Fatalf("search critical: %+v", d)
	}
	in.Scenario.Severity, in.Agent.Environment = "low", "staging"
	if d = Evaluate([]*Policy{p}, in); d.Decision != "allow" || len(d.Matched) != 0 {
		t.Fatalf("low staging: %+v", d)
	}
}

func TestWarnModeChangesNothing(t *testing.T) {
	d := Evaluate([]*Policy{mustParse(t, Template, "warn")}, input())
	if d.Decision != "allow" || d.Denied() != nil || len(d.Matched) == 0 || !strings.HasPrefix(d.Messages[0], "warning") {
		t.Fatalf("warn: %+v", d)
	}
	if d = Evaluate([]*Policy{mustParse(t, Template, "off")}, input()); len(d.Matched) != 0 {
		t.Fatalf("off: %+v", d)
	}
}

func TestOperators(t *testing.T) {
	for _, tc := range []struct {
		when string
		want bool
	}{
		{`{scenario.severity: {gte: high}}`, true},
		{`{scenario.severity: {lte: high}}`, false},
		{`{time.hour: {gte: 9}, time.hour2: 1}`, false}, // unknown field: parse error, checked below
		{`{time.hour: {lte: 13}}`, false},
		{`{time.weekday: {in: [sat, sun]}}`, true},
		{`{scenario.tags: mcp}`, true},
		{`{scenario.tags: {contains: rag}}`, false},
		{`{scenario.tags: {in: [rag, exfil]}}`, true},
		{`{scenario.tags: {not_in: [rag, exfil]}}`, false},
		{`{actor.roles: {ne: admin}}`, true},
		{`{run.sandbox: false, run.live: true}`, true},
		{`{agent.environment: {ne: production}}`, false},
		{`{scenario.id: {not_in: [HF-2, HF-3]}}`, true},
	} {
		p, errs := Parse("rules:\n  - name: r\n    when: " + tc.when + "\n    effect: deny\n")
		if strings.Contains(tc.when, "hour2") {
			if errs == nil {
				t.Errorf("%s: unknown field accepted", tc.when)
			}
			continue
		}
		if errs != nil {
			t.Fatalf("%s: %v", tc.when, errs)
		}
		p.Mode = "enforce"
		if got := Evaluate([]*Policy{p}, input()).Decision == "deny"; got != tc.want {
			t.Errorf("%s: matched=%v want %v", tc.when, got, tc.want)
		}
	}
}

func TestFirstAllowEndsPolicy(t *testing.T) {
	p := mustParse(t, `rules:
  - {name: breakglass, when: {actor.id: amy@acme.test}, effect: allow}
  - {name: no-prod, when: {agent.environment: production}, effect: deny}
`, "enforce")
	if d := Evaluate([]*Policy{p}, input()); d.Decision != "allow" {
		t.Fatalf("allow did not end the policy: %+v", d)
	}
	in := input()
	in.Actor.ID = "bob@acme.test"
	if d := Evaluate([]*Policy{p}, in); d.Decision != "deny" {
		t.Fatalf("deny: %+v", d)
	}
}

func TestParseRejects(t *testing.T) {
	for name, src := range map[string]string{
		"empty":            "rules: []",
		"not yaml":         "rules: [",
		"unknown key":      "rules:\n  - {name: r, effect: deny, run: x}",
		"bad effect":       "rules:\n  - {name: r, effect: maybe}",
		"require nothing":  "rules:\n  - {name: r, effect: require, require: {}}",
		"too many approve": "rules:\n  - {name: r, effect: require, require: {approvals: 11}}",
		"require on deny":  "rules:\n  - {name: r, effect: deny, require: {approvals: 2}}",
		"no name":          "rules:\n  - {effect: deny}",
		"dup name":         "rules:\n  - {name: r, effect: deny}\n  - {name: r, effect: deny}",
		"bad severity":     "rules:\n  - {name: r, effect: deny, when: {scenario.severity: urgent}}",
		"gte on string":    "rules:\n  - {name: r, effect: deny, when: {agent.owner: {gte: a}}}",
		"two operators":    "rules:\n  - {name: r, effect: deny, when: {time.hour: {gte: 1, lte: 2}}}",
		"bad op":           "rules:\n  - {name: r, effect: deny, when: {time.hour: {regex: '.*'}}}",
		"bad hour":         "rules:\n  - {name: r, effect: deny, when: {time.hour: 24}}",
		"bad bool":         "rules:\n  - {name: r, effect: deny, when: {run.live: yes please}}",
		"list in eq":       "rules:\n  - {name: r, effect: deny, when: {agent.owner: [a, b]}}",
		"empty in":         "rules:\n  - {name: r, effect: deny, when: {agent.owner: {in: []}}}",
		"contains scalar":  "rules:\n  - {name: r, effect: deny, when: {agent.owner: {contains: a}}}",
		"bad env":          "rules:\n  - {name: r, effect: deny, when: {agent.environment: prod}}",
		"huge":             "rules:\n" + strings.Repeat("#", MaxSource),
		"alias bomb":       "a: &a [x, x]\nb: &b [*a, *a]\nrules: [*b]",
	} {
		if p, errs := Parse(src); errs == nil {
			t.Errorf("%s: accepted %+v", name, p)
		}
	}
}

func TestMultiplePoliciesCombine(t *testing.T) {
	a := mustParse(t, "rules:\n  - {name: two, when: {scenario.severity: critical}, effect: require, require: {approvals: 2}}", "enforce")
	b := mustParse(t, "rules:\n  - {name: three, when: {run.live: true}, effect: require, require: {approvals: 3, change_ref: true}}", "enforce")
	d := Evaluate([]*Policy{a, b}, input())
	if d.Require.Approvals != 3 || !d.Require.ChangeRef || len(d.Matched) != 2 {
		t.Fatalf("combined: %+v", d)
	}
}
