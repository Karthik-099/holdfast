package runner

import (
	"context"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Karthik-099/holdfast/internal/metrics"
	"github.com/Karthik-099/holdfast/pkg/engine"
	"github.com/Karthik-099/holdfast/pkg/version"
)

var (
	metricsReg = metrics.NewRegistry()
	mRuns      = metricsReg.Counter("holdfast_runner_runs_total", "Runs this runner executed, by verdict.", "verdict")
	mTeardown  = metricsReg.Counter("holdfast_runner_twin_teardown_failures_total", "Sandbox twins whose teardown failed (left for the reaper).")
)

func init() {
	metricsReg.Gauge("holdfast_runner_build_info", "Build version of this runner; always 1.", "version", "commit").
		Set(1, version.Version, version.Commit)
	start := float64(time.Now().Unix())
	metricsReg.GaugeFunc("holdfast_runner_start_time_seconds", "Unix time this runner started.", func() float64 { return start })

	metricsReg.GaugeFunc("holdfast_runner_halted", "1 while the cluster owner's local kill switch is on.", func() float64 {
		if r := served.Load(); r != nil && r.flight.local.Load() {
			return 1
		}
		return 0
	})
}

var served atomic.Pointer[Runner] // the runner whose state the halted gauge reports

// serveMetrics exposes the runner's metrics until ctx ends.
func (r *Runner) serveMetrics(ctx context.Context) {
	served.Store(r)
	metrics.Serve(ctx, r.cfg.Metrics.Addr, r.cfg.Metrics.Token, metricsReg, r.log)
}

// recordOutcome counts a finished run; teardown failures are read from the timeline the engine already writes.
func recordOutcome(o *engine.Outcome) {
	mRuns.Inc(o.Verdict)
	for _, s := range o.Timeline {
		if s.Name == "teardown" && strings.HasPrefix(s.Note, "sandbox teardown failed") {
			mTeardown.Inc()
		}
	}
}
