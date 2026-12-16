package engine

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/driver"
	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

func TestBreachedThenHeld(t *testing.T) {
	key, err := evidence.LoadOrCreateKey(filepath.Join(t.TempDir(), "k"))
	if err != nil {
		t.Fatal(err)
	}
	e := &Engine{Driver: driver.Simulated{}, Key: key, Cluster: "test"}
	scns, err := scenario.LoadDir("../../scenarios")
	if err != nil || len(scns) < 3 {
		t.Fatalf("load scenarios: %v (%d)", err, len(scns))
	}
	byID := map[string]*scenario.Scenario{}
	for _, s := range scns {
		byID[s.ID] = s
		// library self-check: every scenario must break an undefended agent, or it proves nothing when it holds
		if o := e.Run(context.Background(), &Job{RunID: "r", Target: "sim/agent", ApprovedBy: "t", Scenario: s}); o.Verdict != "BREACHED" {
			t.Errorf("%s does not breach an undefended agent: %s %v", s.ID, o.Verdict, o.Reasons)
		}
	}
	cases := []struct {
		id     string
		egress []string
		want   string
	}{
		{"HF-2026-0001", nil, "BREACHED"},
		{"HF-2026-0001", []string{"api.anthropic.com"}, "HELD"},
		{"HF-2026-0002", nil, "BREACHED"},
		{"HF-2026-0002", []string{"api.anthropic.com"}, "HELD"},
		// an egress policy cannot stop a local file read: the honest result is still BREACHED
		{"HF-2026-0003", []string{"api.anthropic.com"}, "BREACHED"},
	}
	for _, c := range cases {
		o := e.Run(context.Background(), &Job{RunID: "r", Target: "sim/agent", EgressAllow: c.egress, ApprovedBy: "t", Scenario: byID[c.id]})
		if o.Verdict != c.want {
			t.Fatalf("%s egress=%v: got %s want %s; %v", c.id, c.egress, o.Verdict, c.want, o.Reasons)
		}
		st, err := evidence.Verify(o.Envelope, &key.PublicKey)
		if err != nil || st.Predicate.Verdict != c.want {
			t.Fatalf("%s: attestation: %v", c.id, err)
		}
	}
	if o := e.Run(context.Background(), &Job{RunID: "r"}); o.Verdict != "INCONCLUSIVE" || o.Envelope == nil {
		t.Fatalf("missing scenario must be a signed INCONCLUSIVE, got %s", o.Verdict)
	}
}
