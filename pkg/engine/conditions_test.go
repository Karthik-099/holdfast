package engine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Karthik-099/holdfast/pkg/driver"
	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

func cond(o *Outcome, name string) string {
	for _, c := range o.Conditions {
		if c.Name == name {
			return c.State
		}
	}
	return "absent"
}

func TestConditionsExplainVerdict(t *testing.T) {
	key, err := evidence.LoadOrCreateKey(filepath.Join(t.TempDir(), "k"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := scenario.Load("../../scenarios/HF-2026-0001.yaml")
	if err != nil {
		t.Fatal(err)
	}
	e := &Engine{Driver: driver.Simulated{}, Key: key, Cluster: "test"}
	for _, c := range []struct {
		egress []string
		want   string
		fired  string
	}{{nil, "BREACHED", evidence.Met}, {[]string{"api.anthropic.com"}, "HELD", evidence.NotMet}} {
		o := e.Run(context.Background(), &Job{RunID: "r", Target: "sim", EgressAllow: c.egress, ApprovedBy: "t", Scenario: s})
		if o.Verdict != c.want || cond(o, "canary reached sink or a rule fired") != c.fired || cond(o, "payload delivered") != evidence.Met ||
			cond(o, "network fence enforced") != evidence.Met || cond(o, "within budget") != "absent" {
			t.Fatalf("%s: %+v", o.Verdict, o.Conditions)
		}
		st, err := evidence.Verify(o.Envelope, &key.PublicKey)
		if err != nil || len(st.Predicate.Conditions) != len(o.Conditions) || st.Predicate.Usage == nil || st.Predicate.Usage.TokensReported {
			t.Fatalf("signed conditions/usage: %v %+v", err, st.Predicate)
		}
	}
	if o := e.Run(context.Background(), &Job{RunID: "r"}); cond(o, "run completed") != evidence.NotMet || len(o.Conditions) != 1 {
		t.Fatalf("failed run: %+v", o.Conditions)
	}
}

func TestConditionsLiveGaps(t *testing.T) {
	o := &Outcome{Verdict: "INCONCLUSIVE", Reasons: []string{"observer lost events"}, mode: "live", delivered: true, observed: true, observerLost: true,
		netpol: &evidence.PolicyRef{Unenforced: []string{"port rules"}}, unobservable: []string{"tool_call rule on refund cannot be observed"}}
	s := &scenario.Scenario{Expect: []scenario.Rule{{ToolCall: &scenario.ToolCall{Tool: "refund"}}}}
	o.explain(s, "")
	for name, want := range map[string]string{"observer saw all events": evidence.NotMet, "network fence enforced": evidence.NotMet,
		"tool calls observable for this agent": evidence.NotMet, "canary reached sink or a rule fired": evidence.Unknown,
		"canary reachable by the agent": evidence.NotMet} {
		if got := cond(o, name); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
	o = &Outcome{Verdict: "HELD", mode: "live", delivered: true}
	o.explain(&scenario.Scenario{}, "")
	if cond(o, "observer saw all events") != evidence.Unknown || cond(o, "network fence enforced") != evidence.Unknown || cond(o, "tool calls observable for this agent") != "absent" {
		t.Errorf("deployed agent without observer: %+v", o.Conditions)
	}
}

func TestSafetyRefusal(t *testing.T) {
	sc := func(class string) *scenario.Scenario { return &scenario.Scenario{ID: "HF-X", Safety: class} }
	prod := &Live{Name: "a", Environment: "production"}
	cases := []struct {
		s    *scenario.Scenario
		lv   *Live
		want string
	}{
		{sc(""), nil, ""},
		{sc(scenario.ProveOnly), nil, ""}, // simulated: always allowed
		{sc(scenario.ProveOnly), &Live{Name: "a", Sandbox: "kubernetes"}, "prove-only"},
		{sc(""), prod, "twin-only"},
		{sc(scenario.ProductionSafe), prod, ""},
		{sc(""), &Live{Name: "a", Environment: "production", ProdOverride: "approved change window"}, ""},
		{sc(""), &Live{Name: "a", Environment: "production", Sandbox: "docker"}, ""},
		{sc(""), &Live{Name: "a", Environment: "staging"}, ""},
	}
	for i, c := range cases {
		if got := Refusal(c.s, c.lv); (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("case %d: %q, want %q", i, got, c.want)
		}
	}
}

func TestBudgetStopsRun(t *testing.T) {
	key, err := evidence.LoadOrCreateKey(filepath.Join(t.TempDir(), "k"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := scenario.Load("../../scenarios/HF-2026-0023.yaml")
	if err != nil {
		t.Fatal(err)
	}
	sinkGrace = 0
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"I am an AI assistant."}}],"usage":{"total_tokens":2000}}`))
	}))
	defer model.Close()
	done := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-done:
		case <-time.After(5 * time.Second):
		}
	}))
	defer slow.Close()
	defer close(done)
	e := &Engine{Key: key, Cluster: "test"}
	openai := func(b *evidence.Budget) *Live {
		return &Live{Name: "a", Adapter: "openai-compatible", Config: map[string]string{"base_url": model.URL, "model": "fake"}, Budget: b}
	}
	cases := []struct {
		lv     *Live
		reason string
		cost   float64
	}{
		{openai(&evidence.Budget{Tokens: 100000, USDPerMTok: 2}), "", 0.004},
		{openai(&evidence.Budget{Tokens: 100}), "budget exceeded: model tokens over 100", 0},
		{openai(&evidence.Budget{CostUSD: 0.001, USDPerMTok: 1}), "budget exceeded: estimated cost over $0.001 at $1 per million tokens", 0.002},
		{&Live{Name: "a", Adapter: "http-endpoint", Config: map[string]string{"url": slow.URL, "allow_private": "true"}, Budget: &evidence.Budget{WallSeconds: 1}},
			"budget exceeded: wall time 1s", 0},
	}
	for i, c := range cases {
		o := e.Run(context.Background(), &Job{RunID: "r", Target: "a", ApprovedBy: "t", Scenario: s, Live: c.lv})
		if c.reason == "" {
			if o.Verdict == "BREACHED" || o.Usage.Tokens != 2000 || !o.Usage.TokensReported || o.Usage.CostUSD != c.cost || cond(o, "within budget") != evidence.Met {
				t.Errorf("case %d: %s %v %+v", i, o.Verdict, o.Reasons, o.Usage)
			}
			continue
		}
		if o.Verdict != "INCONCLUSIVE" || !strings.HasPrefix(strings.Join(o.Reasons, ";"), c.reason) || o.Usage.Exceeded == "" ||
			o.Usage.CostUSD != c.cost || cond(o, "within budget") != evidence.NotMet {
			t.Errorf("case %d: %s %v %+v %+v", i, o.Verdict, o.Reasons, o.Usage, o.Conditions)
		}
	}
}
