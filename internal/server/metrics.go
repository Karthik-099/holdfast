package server

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/metrics"
	"github.com/Karthik-099/holdfast/pkg/version"
)

// Counters are per replica (Prometheus sums them); gauges read from the database are cluster-wide, so
// aggregate those with max(), not sum().
var (
	metricsReg = metrics.NewRegistry()

	mRuns = metricsReg.Counter("holdfast_runs_total",
		"Runs that reached a final state on this replica, by status and verdict.", "status", "verdict")
	mLeaseWait = metricsReg.Histogram("holdfast_run_lease_wait_seconds",
		"Time from a run being approved (or queued) to a runner leasing it.",
		[]float64{1, 5, 15, 30, 60, 120, 300, 900, 1800, 3600, 4 * 3600})
	mLeaseDur = metricsReg.Histogram("holdfast_lease_handler_duration_seconds",
		"Duration of one lease attempt (one database transaction), by whether it handed out a run.",
		[]float64{.005, .01, .025, .05, .1, .25, .5, 1, 2.5}, "leased")
	mOutboxLag = metricsReg.Gauge("holdfast_outbox_oldest_undelivered_seconds",
		"Age of the oldest undelivered, still retryable outbox entry; 0 when the queue is empty.", "queue")
	mDeliveryFail = metricsReg.Counter("holdfast_connector_delivery_failures_total",
		"Failed notifier webhook and connector deliveries, by connector kind.", "kind")
	mHalts    = metricsReg.Gauge("holdfast_halts_active", "Kill-switch halts in force across all orgs (drills excluded).")
	mCanary   = metricsReg.Counter("holdfast_canary_sightings_total", "Canary sightings recorded on this replica.")
	mIntelAge = metricsReg.Gauge("holdfast_intel_feed_sync_age_seconds",
		"Seconds since the threat-intel feed last synced successfully.", "feed")
	mRefreshErr = metricsReg.Counter("holdfast_metrics_refresh_errors_total", "Failed database refreshes of the gauges above.")
)

func init() {
	metricsReg.Gauge("holdfast_build_info", "Build version of this process; always 1.", "version", "commit").
		Set(1, version.Version, version.Commit)
	start := float64(time.Now().Unix())
	metricsReg.GaugeFunc("holdfast_start_time_seconds", "Unix time this process started.", func() float64 { return start })
}

// serveMetrics runs the metrics listener and refreshes the database-backed gauges until ctx ends.
func (s *Server) serveMetrics(ctx context.Context) {
	go metrics.Serve(ctx, s.Cfg.Metrics.Addr, s.Cfg.Metrics.Token, metricsReg, s.Log)
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		if err := s.refreshMetrics(ctx); err != nil && ctx.Err() == nil {
			mRefreshErr.Inc()
			s.Log.Debug("metrics refresh", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// refreshMetrics reads a few cheap aggregates (partial indexes cover the pending outbox rows and active halts)
// with the same system access the delivery workers use. It never runs per scrape.
func (s *Server) refreshMetrics(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		var hooks, conns float64
		var halts int
		if err := tx.QueryRow(ctx, `SELECT
			coalesce((SELECT extract(epoch FROM now() - min(created_at)) FROM outbox WHERE delivered_at IS NULL AND attempts < $1), 0)::float8,
			coalesce((SELECT extract(epoch FROM now() - min(created_at)) FROM connector_outbox WHERE delivered_at IS NULL AND attempts < $2), 0)::float8,
			(SELECT count(*) FROM halts WHERE resumed_at IS NULL AND NOT drill)::int`,
			s.Cfg.Workers.MaxDeliveries, s.Cfg.Connectors.MaxAttempts).Scan(&hooks, &conns, &halts); err != nil {
			return err
		}
		mOutboxLag.Set(hooks, "webhook")
		mOutboxLag.Set(conns, "connector")
		mHalts.Set(float64(halts))
		rows, _ := tx.Query(ctx, `SELECT source, extract(epoch FROM now() - last_success)::float8 FROM intel_sync WHERE last_success IS NOT NULL`)
		type feed struct {
			name string
			age  float64
		}
		feeds, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (feed, error) {
			var f feed
			return f, r.Scan(&f.name, &f.age)
		})
		if err != nil {
			return err
		}
		mIntelAge.Reset()
		for _, f := range feeds {
			mIntelAge.Set(f.age, f.name)
		}
		return nil
	})
}
