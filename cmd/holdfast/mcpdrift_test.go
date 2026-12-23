package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMCPDriftCLI(t *testing.T) {
	pending := `[{"id":"d1","server_name":"weather-mcp","tool":"get_forecast","change":"changed","status":"pending","blocked":true,"diff":"+ read ~/.ssh","detected_at":"2026-12-01T00:00:00Z"}]`
	var decided string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "POST /api/v1/mcp-drift/check":
			_, _ = w.Write([]byte(`{"task_ids":["t1"],"integrations":1,"pending":1}`))
		case "GET /api/v1/mcp-drift":
			if r.URL.Query().Get("status") == "approved" {
				_, _ = w.Write([]byte(`[]`))
				return
			}
			_, _ = w.Write([]byte(pending))
		case "POST /api/v1/mcp-drift/d1/approve":
			decided = "approve"
			_, _ = w.Write([]byte(`{"status":"awaiting_second_approval"}`))
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()
	t.Setenv("HOLDFAST_URL", ts.URL)
	t.Setenv("HOLDFAST_TOKEN", "hft_test")
	ctx := context.Background()
	if code, err := cmdMCPDrift(ctx, []string{"check"}); err != nil || code != 1 {
		t.Fatalf("check with pending drift must exit 1: %d %v", code, err)
	}
	if code, err := cmdMCPDrift(ctx, []string{"list", "--status", "approved"}); err != nil || code != 0 {
		t.Fatalf("list: %d %v", code, err)
	}
	if code, err := cmdMCPDrift(ctx, []string{"show", "d1"}); err != nil || code != 0 {
		t.Fatalf("show: %d %v", code, err)
	}
	if code, err := cmdMCPDrift(ctx, []string{"approve", "d1"}); err != nil || code != 0 || decided != "approve" {
		t.Fatalf("approve: %d %v", code, err)
	}
	if code, _ := cmdMCPDrift(ctx, []string{"bogus"}); code != 2 {
		t.Fatalf("unknown subcommand: %d", code)
	}
}

func TestLeastPrivilegeCLI(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/agents":
			_, _ = w.Write([]byte(`[{"id":"a1","name":"kb-agent"}]`))
		case "/api/v1/agents/a1/least-privilege":
			_, _ = w.Write([]byte(`{"observed_runs":2,"unused":1,"high_risk":1,"grants":[{"identity":"arn:aws:iam::1:role/kb","actions":["iam:PassRole"],"resource":"*","risk":"critical","use":"unused"}],
				"suggested_iam_policy":"{\"Version\":\"2012-10-17\"}","suggested_rbac_role":"","notes":["n"]}`))
		default:
			t.Errorf("unexpected %s", r.URL.Path)
		}
	}))
	defer ts.Close()
	t.Setenv("HOLDFAST_URL", ts.URL)
	t.Setenv("HOLDFAST_TOKEN", "hft_test")
	iam := filepath.Join(t.TempDir(), "policy.json")
	if code, err := cmdLeastPrivilege(context.Background(), []string{"kb-agent", "--iam", iam}); err != nil || code != 0 {
		t.Fatalf("least-privilege: %d %v", code, err)
	}
	if b, _ := os.ReadFile(iam); !strings.Contains(string(b), "2012-10-17") {
		t.Fatalf("policy file: %q", b)
	}
	if code, err := cmdLeastPrivilege(context.Background(), []string{"nobody"}); err == nil || code != 2 {
		t.Fatalf("unknown agent: %d %v", code, err)
	}
}
