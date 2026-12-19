package metrics

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestExposition(t *testing.T) {
	r := NewRegistry()
	c := r.Counter("hf_runs_total", "Runs.\nSecond \\ line.", "status", "verdict")
	c.Inc("completed", "PASSED")
	c.Add(2, "completed", "PASSED")
	c.Add(-5, "completed", "PASSED") // ignored
	c.Inc("failed", "a\"b\\c\nd")
	g := r.Gauge("hf_lag_seconds", "Lag.")
	g.Set(1.5)
	h := r.Histogram("hf_wait_seconds", "Wait.", []float64{0.1, 1})
	h.Observe(0.05)
	h.Observe(1)
	h.Observe(7)
	r.GaugeFunc("hf_up", "Up.", func() float64 { return 1 })

	var b strings.Builder
	if err := r.Write(&b); err != nil {
		t.Fatal(err)
	}
	want := `# HELP hf_runs_total Runs.\nSecond \\ line.
# TYPE hf_runs_total counter
hf_runs_total{status="completed",verdict="PASSED"} 3
hf_runs_total{status="failed",verdict="a\"b\\c\nd"} 1
# HELP hf_lag_seconds Lag.
# TYPE hf_lag_seconds gauge
hf_lag_seconds 1.5
# HELP hf_wait_seconds Wait.
# TYPE hf_wait_seconds histogram
hf_wait_seconds_bucket{le="0.1"} 1
hf_wait_seconds_bucket{le="1"} 2
hf_wait_seconds_bucket{le="+Inf"} 3
hf_wait_seconds_sum 8.05
hf_wait_seconds_count 3
# HELP hf_up Up.
# TYPE hf_up gauge
hf_up 1
`
	if b.String() != want {
		t.Fatalf("got:\n%s\nwant:\n%s", b.String(), want)
	}
	g.Reset()
	b.Reset()
	_ = r.Write(&b)
	if strings.Contains(b.String(), "hf_lag_seconds 1.5") {
		t.Fatal("Reset kept the series")
	}
}

func TestLabelCountPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("want panic on wrong label count")
		}
	}()
	NewRegistry().Counter("x_total", "x", "a").Inc()
}

func TestHandlerToken(t *testing.T) {
	r := NewRegistry()
	r.GaugeFunc("hf_up", "Up.", func() float64 { return 1 })
	for _, tc := range []struct {
		token, auth, method string
		code                int
	}{
		{"", "", "GET", 200},
		{"s3cret", "", "GET", 401},
		{"s3cret", "Bearer wrong", "GET", 401},
		{"s3cret", "Basic s3cret", "GET", 401},
		{"s3cret", "Bearer s3cret", "GET", 200},
		{"s3cret", "Bearer s3cret", "POST", 405},
	} {
		req := httptest.NewRequest(tc.method, "/metrics", nil)
		if tc.auth != "" {
			req.Header.Set("Authorization", tc.auth)
		}
		w := httptest.NewRecorder()
		Handler(r, tc.token).ServeHTTP(w, req)
		if w.Code != tc.code {
			t.Errorf("token=%q auth=%q %s: got %d want %d", tc.token, tc.auth, tc.method, w.Code, tc.code)
		}
		if w.Code == http.StatusOK && !strings.Contains(w.Body.String(), "hf_up 1") {
			t.Errorf("body missing metric: %q", w.Body.String())
		}
	}
}
