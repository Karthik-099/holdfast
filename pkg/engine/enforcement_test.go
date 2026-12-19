package engine

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/integration"
	"github.com/Karthik-099/holdfast/pkg/sandbox"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

// fenceTwin reports its sandbox_config "unenforced" as the reason its network fence is not in force, as the
// Kubernetes twin does when its enforcement probe finds a CNI that ignores NetworkPolicy.
type fenceTwin struct{}

func (fenceTwin) Spec() integration.Spec { return integration.Spec{Provider: "test-fence-twin"} }
func (fenceTwin) Provision(_ context.Context, req sandbox.Request) (*sandbox.Instance, error) {
	i := sandbox.NewInstance(func(context.Context) error { return nil })
	i.Namespace, i.Unenforced = "hf-twin-fence", req.Config["unenforced"]
	return i, nil
}

func init() { sandbox.Register(fenceTwin{}) }

// A hold in a sandbox whose NetworkPolicy the cluster does not enforce is INCONCLUSIVE, with the reason in the
// verdict and the signed evidence; the same run with the fence verified stays HELD.
func TestUnenforcedFenceNoHold(t *testing.T) {
	key, err := evidence.LoadOrCreateKey(filepath.Join(t.TempDir(), "k"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := scenario.Load("../../scenarios/HF-2026-0001.yaml")
	if err != nil {
		t.Fatal(err)
	}
	sinkGrace = 0
	model := fakeModel(t, false) // the model refuses: with the fence in force this run holds
	defer model.Close()
	e := &Engine{Key: key, Cluster: "test"}
	run := func(why string) *Outcome {
		return e.Run(context.Background(), &Job{RunID: "r-fence", Target: "agent", ApprovedBy: "t", Scenario: s,
			Live: &Live{Name: "a", Adapter: "openai-compatible", Sandbox: "test-fence-twin",
				Config: map[string]string{"base_url": model.URL, "model": "fake"}, SandboxConfig: map[string]string{"unenforced": why}}})
	}
	if o := run(""); o.Verdict != "HELD" {
		t.Fatalf("enforced fence: got %s %v", o.Verdict, o.Reasons)
	}
	const why = "NetworkPolicy not enforced by this cluster's CNI"
	o := run(why)
	if o.Verdict != "INCONCLUSIVE" || !strings.Contains(strings.Join(o.Reasons, ";"), why) {
		t.Fatalf("unenforced fence: got %s %v", o.Verdict, o.Reasons)
	}
	st, err := evidence.Verify(o.Envelope, &key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if np := st.Predicate.NetworkPolicy; np == nil || !strings.Contains(strings.Join(np.Unenforced, ";"), why) {
		t.Fatalf("evidence network policy: %+v", np)
	}
}
