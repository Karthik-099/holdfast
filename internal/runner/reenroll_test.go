package runner

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/Karthik-099/holdfast/internal/config"
	"github.com/Karthik-099/holdfast/pkg/evidence"
)

// TestEnrollAgainSpendsOnlyOnRefusal: an enrollment token is marked spent only when the control plane refuses it
// (401), never because a proxy in between answered 429 or 403.
func TestEnrollAgainSpendsOnlyOnRefusal(t *testing.T) {
	code := http.StatusTooManyRequests
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }))
	t.Cleanup(ts.Close)
	dir := t.TempDir()
	key, err := evidence.LoadOrCreateKey(filepath.Join(dir, "signing.key"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultRunner()
	cfg.Server, cfg.StateDir, cfg.EnrollToken = ts.URL, dir, "hfe_fresh"
	r := &Runner{cfg: cfg, log: slog.New(slog.NewTextHandler(io.Discard, nil)), key: key, http: ts.Client(),
		creds: creds{Server: ts.URL, ClusterID: "cluster-1", RunnerToken: "hfr_old"}}
	for _, c := range []int{http.StatusTooManyRequests, http.StatusForbidden, http.StatusNotFound} {
		code = c
		if r.enrollAgain(context.Background(), "hfe_fresh") == nil {
			t.Fatalf("%d: enrolled", c)
		}
		if r.freshEnrollToken() != "hfe_fresh" {
			t.Fatalf("%d spent the token", c)
		}
	}
	code = http.StatusUnauthorized
	_ = r.enrollAgain(context.Background(), "hfe_fresh")
	if r.freshEnrollToken() != "" {
		t.Fatal("a refused token is offered again")
	}
}
