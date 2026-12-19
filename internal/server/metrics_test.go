package server

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/metrics"
)

func TestRefreshMetrics(t *testing.T) {
	s, _, _, ctx := connectorServer(t)
	if err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO intel_sync (source, last_attempt, last_success) VALUES ('metrics-test-feed', now(), now() - interval '90 seconds')
			ON CONFLICT (source) DO UPDATE SET last_success = excluded.last_success`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.refreshMetrics(ctx); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	metrics.Handler(metricsReg, "t0ken").ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	if w.Code != 401 {
		t.Fatalf("no token: got %d", w.Code)
	}
	r := httptest.NewRequest("GET", "/metrics", nil)
	r.Header.Set("Authorization", "Bearer t0ken")
	w = httptest.NewRecorder()
	metrics.Handler(metricsReg, "t0ken").ServeHTTP(w, r)
	body := w.Body.String()
	for _, want := range []string{
		`holdfast_outbox_oldest_undelivered_seconds{queue="webhook"}`,
		`holdfast_outbox_oldest_undelivered_seconds{queue="connector"}`,
		"holdfast_halts_active ",
		`holdfast_intel_feed_sync_age_seconds{feed="metrics-test-feed"} 9`,
		"holdfast_build_info{",
		"# TYPE holdfast_runs_total counter",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics missing %q:\n%s", want, body)
		}
	}
}
