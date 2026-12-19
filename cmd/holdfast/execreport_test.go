package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestReportExecutive(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/reports/executive" || r.URL.Query().Get("from") != "2026-01-01" || r.Header.Get("Authorization") != "Bearer hft_x" {
			http.Error(w, "bad request", 400)
			return
		}
		_, _ = w.Write([]byte("<!DOCTYPE html><p>ok</p>"))
	}))
	defer ts.Close()
	t.Setenv("HOLDFAST_TOKEN", "hft_x")
	out := filepath.Join(t.TempDir(), "r.html")
	if code, err := cmdReport(context.Background(), []string{"executive", "--server", ts.URL, "--from", "2026-01-01", "-o", out}); code != 0 || err != nil {
		t.Fatal(code, err)
	}
	if b, _ := os.ReadFile(out); string(b) != "<!DOCTYPE html><p>ok</p>" {
		t.Fatalf("%q", b)
	}
}
