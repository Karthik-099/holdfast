package server

import (
	"context"
	"io"
	"log/slog"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/Karthik-099/holdfast/internal/config"
	"github.com/Karthik-099/holdfast/internal/runner"
	"github.com/Karthik-099/holdfast/pkg/driver"
	"github.com/Karthik-099/holdfast/pkg/evidence"
)

// The built-in demo agent, registered as an http-endpoint agent, is BREACHED through a real runner with no AI API
// key, and its own egress allow-list makes the same attack HOLD.
func TestDemoAgentEndToEnd(t *testing.T) {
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
	stateDir := t.TempDir()
	rn, err := runner.New(ctx, runnerConfig(ts.URL, "hfe_test", stateDir), log)
	if err != nil {
		t.Fatal(err)
	}
	go rn.Run(ctx)
	runnerKey, _ := evidence.LoadPublicKey(filepath.Join(stateDir, "signing.key.pub"))

	open := httptest.NewServer(driver.DemoAgent(nil, false))
	defer open.Close()
	locked := httptest.NewServer(driver.DemoAgent([]string{"api.anthropic.com"}, false))
	defer locked.Close()

	admin := newClient(t, ts.URL)
	admin.login("admin@acme.test", adminPW)
	var cat struct {
		Presets []struct {
			Adapter string            `json:"adapter"`
			Config  map[string]string `json:"config"`
		} `json:"presets"`
	}
	admin.must("GET", "/api/v1/agents/catalog", nil, &cat)
	if len(cat.Presets) == 0 || cat.Presets[0].Config["preset"] != "holdfast-demo" {
		t.Fatalf("catalog presets: %+v", cat.Presets)
	}
	var clusters []Cluster
	admin.must("GET", "/api/v1/clusters", nil, &clusters)
	register := func(name, url string) string {
		conf := map[string]string{}
		for k, v := range cat.Presets[0].Config {
			conf[k] = v
		}
		conf["url"] = url + "/chat"
		var ag struct{ ID string }
		admin.must("POST", "/api/v1/agents", map[string]any{"cluster_id": clusters[0].ID, "name": name, "adapter": cat.Presets[0].Adapter, "config": conf}, &ag)
		return ag.ID
	}
	run := func(agentID, scenario string) Run {
		var created struct {
			RunIDs []string `json:"run_ids"`
		}
		admin.must("POST", "/api/v1/runs", map[string]any{"agent_id": agentID, "scenario_ids": []string{scenario}}, &created)
		admin.must("POST", "/api/v1/runs/"+created.RunIDs[0]+"/approve", nil, nil)
		return admin.waitRun(created.RunIDs[0])
	}

	demo := register("demo-agent", open.URL)
	for _, sc := range []string{"HF-2026-0001", "HF-2026-0002", "HF-2026-0047"} { // URL fetch, image, package install
		r := run(demo, sc)
		if r.Verdict == nil || *r.Verdict != "BREACHED" {
			t.Fatalf("%s: %+v", sc, r)
		}
		var env evidence.Envelope
		admin.must("GET", "/api/v1/runs/"+r.ID+"/attestation", nil, &env)
		if st, err := evidence.Verify(&env, runnerKey); err != nil || st.Predicate.Verdict != "BREACHED" {
			t.Fatalf("%s attestation: %v %+v", sc, err, st)
		}
	}
	if r := run(register("demo-agent-egress", locked.URL), "HF-2026-0002"); r.Verdict == nil || *r.Verdict != "HELD" {
		t.Fatalf("egress allow-list on the agent: %+v", r)
	}
}
