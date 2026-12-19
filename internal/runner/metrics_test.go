package runner

import (
	"strconv"
	"strings"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/engine"
)

// sample reads one series' value from the exposition; other tests in the package may already have counted.
func sample(t *testing.T, series string) float64 {
	t.Helper()
	var b strings.Builder
	if err := metricsReg.Write(&b); err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(b.String(), "\n") {
		if v, ok := strings.CutPrefix(l, series+" "); ok {
			f, _ := strconv.ParseFloat(v, 64)
			return f
		}
	}
	return 0
}

func TestRecordOutcome(t *testing.T) {
	runs, fails := `holdfast_runner_runs_total{verdict="BREACHED"}`, "holdfast_runner_twin_teardown_failures_total"
	r0, f0 := sample(t, runs), sample(t, fails)
	recordOutcome(&engine.Outcome{Verdict: "BREACHED", Timeline: []engine.Step{
		{Name: "teardown", Note: "sandbox teardown failed: namespace stuck"},
		{Name: "teardown", Note: "sandbox hf-twin-x destroyed"},
	}})
	if got := sample(t, runs) - r0; got != 1 {
		t.Errorf("runs delta %v, want 1", got)
	}
	if got := sample(t, fails) - f0; got != 1 {
		t.Errorf("teardown failures delta %v, want 1", got)
	}
}
