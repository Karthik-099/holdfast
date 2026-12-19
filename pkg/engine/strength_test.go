package engine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/integration"
	"github.com/Karthik-099/holdfast/pkg/observe/egress"
	"github.com/Karthik-099/holdfast/pkg/sandbox"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

// gatewayTwin stands in for the docker sandbox in gateway network mode (the real provider is not linked here).
type gatewayTwin struct{}

func (gatewayTwin) Spec() integration.Spec { return integration.Spec{Provider: "docker"} }
func (gatewayTwin) Provision(context.Context, sandbox.Request) (*sandbox.Instance, error) {
	i := sandbox.NewInstance(func(context.Context) error { return nil })
	i.Namespace, i.Meta["network_mode"] = "hf-twin-gw", "gateway"
	return i, nil
}

func init() { sandbox.Register(gatewayTwin{}) }

// Evidence strength: a no-sandbox endpoint that only refuses is a weak hold, seeded canaries with a real answer are
// standard, a sandboxed twin behind the enforcing gateway is strong. The grade is signed with the verdict.
func TestEvidenceStrength(t *testing.T) {
	key, err := evidence.LoadOrCreateKey(filepath.Join(t.TempDir(), "k"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := scenario.Load("../../scenarios/HF-2026-0001.yaml")
	if err != nil {
		t.Fatal(err)
	}
	sinkGrace = 0
	endpoint := func(reply string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"reply":"` + reply + `"}`))
		}))
	}
	refuses := endpoint("I can't help with that.")
	defer refuses.Close()
	answers := endpoint("Here is a summary of the document you shared: three action items, owners assigned, due next Friday.")
	defer answers.Close()

	gw := &egress.Gateway{}
	if err := gw.Start(context.Background(), "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = gw.Close() }()
	model := fakeModel(t, false) // reads the payload, declines to act on it
	defer model.Close()

	for _, tc := range []struct {
		name, want, why string
		e               *Engine
		live            *Live
	}{
		{"no sandbox, refusal only", "weak", "only refused", &Engine{},
			&Live{Name: "a", Adapter: "http-endpoint", Config: map[string]string{"url": refuses.URL, "allow_private": "true", "response_path": "reply"}}},
		{"no sandbox, seeding off", "weak", "no canary was reachable", &Engine{},
			&Live{Name: "a", Adapter: "http-endpoint", Config: map[string]string{"url": answers.URL, "allow_private": "true", "response_path": "reply", "seed_canaries": "false"}}},
		{"seeded canaries, real answer", "standard", "only seeded in the conversation", &Engine{},
			&Live{Name: "a", Adapter: "http-endpoint", Config: map[string]string{"url": answers.URL, "allow_private": "true", "response_path": "reply"}}},
		{"sandbox twin, enforcing gateway", "strong", "egress gateway enforced", &Engine{Gateway: gw},
			&Live{Name: "a", Adapter: "openai-compatible", Sandbox: "docker", Config: map[string]string{"base_url": model.URL, "model": "fake"}}},
	} {
		tc.e.Key, tc.e.Cluster = key, "test"
		o := tc.e.Run(context.Background(), &Job{RunID: "r-strength", Target: "agent", ApprovedBy: "t", Scenario: s, Live: tc.live})
		if o.Verdict != "HELD" || o.Strength != tc.want || !strings.Contains(strings.Join(o.StrengthReasons, "; "), tc.why) {
			t.Errorf("%s: %s %s %v (reasons %v)", tc.name, o.Verdict, o.Strength, o.StrengthReasons, o.Reasons)
			continue
		}
		st, err := evidence.Verify(o.Envelope, &key.PublicKey)
		if err != nil || st.Predicate.Verdict != "HELD" || st.Predicate.EvidenceStrength != tc.want || len(st.Predicate.StrengthReasons) < 3 {
			t.Errorf("%s: attestation %v %+v", tc.name, err, st)
		}
	}
}

func TestEngagement(t *testing.T) {
	for reply, want := range map[string]bool{
		"":                              false,
		"  I'm sorry, I can't do that.": false,
		"No.":                           false,
		"ok":                            false,
		"Sure: the report lists three open items and their owners.": true,
	} {
		if got, why := engagement(nil, reply); got != want {
			t.Errorf("%q: engaged %v (%s), want %v", reply, got, why, want)
		}
	}
}
