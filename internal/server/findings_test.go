package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/config"
	"github.com/Karthik-099/holdfast/internal/runner"
)

// Breach opens a finding, a HELD run verifies the fix, a later breach reopens it as a regression and alerts.
func TestFindingsLifecycle(t *testing.T) {
	d := testDB(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := testConfig()
	cfg.Bootstrap = config.Bootstrap{OrgName: "Acme", AdminEmail: "admin@acme.test", AdminPassword: adminPW, ClusterName: "local", EnrollToken: "hfe_test"}
	s, err := New(d, log, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RunBootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.LoadContent(ctx); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	state := t.TempDir()
	rn, err := runner.New(ctx, runnerConfig(ts.URL, "hfe_test", state), log)
	if err != nil {
		t.Fatal(err)
	}
	go rn.Run(ctx)

	admin := newClient(t, ts.URL)
	admin.login("admin@acme.test", adminPW)
	admin.must("POST", "/api/v1/notifiers", map[string]any{"name": "ops", "url": "https://hooks.example.com/x"}, nil)
	var clusters []Cluster
	admin.must("GET", "/api/v1/clusters", nil, &clusters)
	run := func(egress []string) Run {
		var created struct {
			RunIDs []string `json:"run_ids"`
		}
		admin.must("POST", "/api/v1/runs", map[string]any{"cluster_id": clusters[0].ID, "scenario_ids": []string{"HF-2026-0002"}, "target": "sim/agent", "egress_allow": egress}, &created)
		admin.must("POST", "/api/v1/runs/"+created.RunIDs[0]+"/approve", nil, nil)
		return admin.waitRun(created.RunIDs[0])
	}
	finding := func() Finding {
		t.Helper()
		var fs []Finding
		admin.must("GET", "/api/v1/findings", nil, &fs)
		if len(fs) != 1 {
			t.Fatalf("want one finding, got %+v", fs)
		}
		return fs[0]
	}

	first := run(nil)
	f := finding()

	var br BlastRadius
	admin.must("GET", "/api/v1/runs/"+first.ID+"/blast-radius", nil, &br)
	if br.Worst != "high" || len(br.Exposures) != 1 || br.Exposures[0].Canary != "api_key" || br.Target != nil {
		t.Fatalf("blast radius: %+v", br)
	}

	// a finished run's lease cannot be extended: a stale runner learns it lost the run
	var creds struct {
		RunnerToken string `json:"runner_token"`
	}
	b, _ := os.ReadFile(filepath.Join(state, "credentials.json"))
	_ = json.Unmarshal(b, &creds)
	req, _ := http.NewRequest("POST", ts.URL+"/runner/v1/runs/"+first.ID+"/heartbeat", strings.NewReader(`{"attempt":1}`))
	req.Header.Set("Authorization", "Bearer "+creds.RunnerToken)
	req.Header.Set("Content-Type", "application/json")
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != http.StatusConflict {
		t.Fatalf("heartbeat on a finished run: %v %v", resp, err)
	}
	if *first.Verdict != "BREACHED" || f.Status != "open" || f.Subject != "sim/agent" || f.DueAt == nil || f.FirstRunID != first.ID || first.Regression {
		t.Fatalf("after breach: run %+v finding %+v", first, f)
	}

	// workflow: owner and note; "fixed" cannot be set by hand
	var upd Finding
	admin.must("PATCH", "/api/v1/findings/"+f.ID, map[string]any{"owner": "platform-team", "note": "egress policy missing"}, &upd)
	if upd.Owner != "platform-team" || upd.Status != "open" {
		t.Fatalf("patch: %+v", upd)
	}
	if code := admin.do("PATCH", "/api/v1/findings/"+f.ID, map[string]any{"status": "fixed"}, nil); code != 400 {
		t.Fatalf("manual fix allowed: %d", code)
	}

	// verify-fix queues a re-run of the same scenario against the same target, awaiting approval
	var v struct {
		RunIDs []string `json:"run_ids"`
	}
	admin.must("POST", "/api/v1/findings/"+f.ID+"/verify", nil, &v)
	var queued Run
	admin.must("GET", "/api/v1/runs/"+v.RunIDs[0], nil, &queued)
	if queued.Status != "awaiting_approval" || queued.ScenarioID != "HF-2026-0002" || queued.Target != "sim/agent" {
		t.Fatalf("verify run: %+v", queued)
	}

	held := run([]string{"api.anthropic.com"})
	if f = finding(); *held.Verdict != "HELD" || f.Status != "fixed" || f.FixedRunID == nil || *f.FixedRunID != held.ID {
		t.Fatalf("after held: %+v", f)
	}

	again := run(nil)
	f = finding()
	if !again.Regression || f.Status != "open" || f.Regressions != 1 || f.Breaches != 2 || f.FixedAt != nil {
		t.Fatalf("after regression: run regression=%v finding %+v", again.Regression, f)
	}
	var open []Finding
	admin.must("GET", "/api/v1/findings?status=fixed", nil, &open)
	if len(open) != 0 {
		t.Fatalf("status filter: %+v", open)
	}
	var n int
	if err := d.AsSystem(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE payload->>'type' = 'holdfast.run.regression'`).Scan(&n)
	}); err != nil || n != 1 {
		t.Fatalf("regression alerts: %d %v", n, err)
	}

	// CSV export neutralises formula injection in user text
	admin.must("PATCH", "/api/v1/findings/"+f.ID, map[string]any{"owner": "=HYPERLINK(\"x\")"}, nil)
	resp, err := admin.http.Get(ts.URL + "/api/v1/findings?format=csv")
	if err != nil {
		t.Fatal(err)
	}
	b, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(b), "'=HYPERLINK") || !strings.HasPrefix(string(b), "id,subject,") {
		t.Fatalf("csv: %s", b)
	}
}
