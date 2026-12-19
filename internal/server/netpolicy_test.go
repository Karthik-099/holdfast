package server

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Karthik-099/holdfast/internal/config"
	"github.com/Karthik-099/holdfast/pkg/agent"
	"github.com/Karthik-099/holdfast/pkg/runwindow"
)

// Network policies are versioned, production changes need a second person, exports render, and run windows stop
// requests in a blackout and keep lease from starting runs outside them.
func TestNetworkControl(t *testing.T) {
	d := testDB(t)
	ctx := context.Background()
	cfg := testConfig()
	cfg.Bootstrap = config.Bootstrap{OrgName: "Acme", AdminEmail: "admin@acme.test", AdminPassword: adminPW, ClusterName: "local", EnrollToken: "hfe_test"}
	s, err := New(d, slog.New(slog.NewTextHandler(io.Discard, nil)), cfg)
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
	admin := newClient(t, ts.URL)
	admin.login("admin@acme.test", adminPW)
	admin.must("POST", "/api/v1/users", map[string]any{"email": "approver@acme.test", "name": "approver", "password": adminPW, "role": "approver"}, nil)
	approver := newClient(t, ts.URL)
	approver.login("approver@acme.test", adminPW)
	var clusters []Cluster
	admin.must("GET", "/api/v1/clusters", nil, &clusters)
	var staging, prod struct{ ID string }
	admin.must("POST", "/api/v1/agents", map[string]any{"cluster_id": clusters[0].ID, "name": "support-agent", "adapter": "http-endpoint",
		"config": map[string]string{"url": "http://127.0.0.1:1/chat"}}, &staging)
	admin.must("POST", "/api/v1/agents", map[string]any{"cluster_id": clusters[0].ID, "name": "billing-agent", "adapter": "http-endpoint", "environment": "production",
		"config": map[string]string{"url": "http://127.0.0.1:1/chat"}}, &prod)

	rules := map[string]any{"rules": []map[string]any{{"action": "allow", "host": "*.payments.example.com", "port": 443}, {"action": "allow", "cidr": "10.20.0.0/16"}}}
	if code := admin.do("PUT", "/api/v1/agents/"+staging.ID+"/network-policy", map[string]any{"rules": []map[string]any{{"action": "allow", "host": "a..b"}}}, nil); code != http.StatusBadRequest {
		t.Fatalf("invalid rule accepted: %d", code)
	}
	var put struct {
		PolicyID string `json:"policy_id"`
		Version  int
		Status   string
	}
	admin.must("PUT", "/api/v1/agents/"+staging.ID+"/network-policy", rules, &put)
	if put.Status != "active" || put.Version != 1 {
		t.Fatalf("staging change applies at once: %+v", put)
	}
	admin.must("PUT", "/api/v1/agents/"+prod.ID+"/network-policy", rules, &put)
	if put.Status != "pending" {
		t.Fatalf("production change needs approval: %+v", put)
	}
	path := "/api/v1/network-policies/" + put.PolicyID + "/versions/1/"
	if code := admin.do("POST", path+"approve", nil, nil); code != http.StatusForbidden {
		t.Fatalf("author approved own change: %d", code)
	}
	var got struct {
		Active   *struct{ Version int }
		Versions []policyVersion
	}
	admin.must("GET", "/api/v1/agents/"+prod.ID+"/network-policy", nil, &got)
	if got.Active != nil {
		t.Fatal("pending version must not be active")
	}
	approver.must("POST", path+"approve", nil, nil)
	admin.must("GET", "/api/v1/agents/"+prod.ID+"/network-policy", nil, &got)
	if got.Active == nil || got.Active.Version != 1 || got.Versions[0].DecidedBy == nil {
		t.Fatalf("approved version not active: %+v", got)
	}

	for _, f := range []string{"kubernetes", "cilium", "aws-security-group"} {
		req, _ := http.NewRequest("GET", ts.URL+"/api/v1/agents/"+staging.ID+"/network-policy/export?format="+f, nil)
		resp, err := admin.http.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != 200 || !strings.Contains(string(b), "10.20.0.0/16") {
			t.Fatalf("%s export: %d %s", f, resp.StatusCode, b)
		}
	}
	if code := admin.do("GET", "/api/v1/agents/"+staging.ID+"/network-policy/export?format=pf", nil, nil); code != http.StatusBadRequest {
		t.Fatalf("unknown format: %d", code)
	}

	// a profile attached to the agent replaces its own rules
	var prof struct{ ID string }
	admin.must("PUT", "/api/v1/network-profiles/locked-down", map[string]any{"rules": []any{}}, &prof)
	admin.must("PUT", "/api/v1/agents/"+staging.ID+"/network-policy", map[string]any{"profile_id": prof.ID, "rules": []any{}}, nil)
	admin.must("GET", "/api/v1/agents/"+staging.ID+"/network-policy", nil, &got)
	if got.Active == nil {
		t.Fatal("profile policy not active")
	}

	// limits
	admin.must("PUT", "/api/v1/agents/"+staging.ID+"/limits", map[string]any{"max_rps": 2.5, "max_concurrent": 1, "max_tokens": 50000}, nil)
	if code := admin.do("PUT", "/api/v1/agents/"+staging.ID+"/limits", map[string]any{"max_rps": -1}, nil); code != http.StatusBadRequest {
		t.Fatalf("negative cap accepted: %d", code)
	}

	// a blackout refuses run requests
	now := time.Now().UTC()
	blackout := runwindow.Spec{Blackouts: []runwindow.Blackout{{From: now.Add(-time.Hour), To: now.Add(time.Hour), Reason: "freeze"}}}
	admin.must("PUT", "/api/v1/run-windows", map[string]any{"scope": "org", "spec": blackout}, nil)
	runReq := map[string]any{"agent_id": staging.ID, "scenario_ids": []string{"HF-2026-0002"}}
	if code := admin.do("POST", "/api/v1/runs", runReq, nil); code != http.StatusConflict {
		t.Fatalf("run requested during a blackout: %d", code)
	}
	admin.must("DELETE", "/api/v1/run-windows?scope=org&scope_id=", nil, nil)
	var created struct {
		RunIDs []string `json:"run_ids"`
	}
	admin.must("POST", "/api/v1/runs", runReq, &created)
	approver.must("POST", "/api/v1/runs/"+created.RunIDs[0]+"/approve", nil, nil)

	// an agent blackout after approval keeps lease from starting it
	admin.must("PUT", "/api/v1/run-windows", map[string]any{"scope": "agent", "scope_id": staging.ID, "spec": blackout}, nil)
	var me struct {
		OrgID string `json:"org_id"`
	}
	admin.must("GET", "/api/v1/me", nil, &me)
	id := &runnerIdentity{ClusterID: clusters[0].ID, ClusterName: "local", OrgID: me.OrgID}
	if job, err := s.lease(ctx, id); err != nil || job != nil {
		t.Fatalf("lease during the agent's blackout: %+v %v", job, err)
	}
	admin.must("DELETE", "/api/v1/run-windows?scope=agent&scope_id="+staging.ID, nil, nil)
	job, err := s.lease(ctx, id)
	if err != nil || job == nil || job.Live == nil {
		t.Fatalf("lease after the blackout: %+v %v", job, err)
	}
	if job.Live.NetworkPolicy == nil || job.Live.Config[agent.CfgMaxRPS] != "2.5" || job.Live.Config[agent.CfgMaxTokens] != "50000" {
		t.Fatalf("live job misses policy or caps: %+v %v", job.Live.NetworkPolicy, job.Live.Config)
	}
	// max_concurrent 1: a second approved run of the same agent waits while the first runs
	admin.must("POST", "/api/v1/runs", runReq, &created)
	approver.must("POST", "/api/v1/runs/"+created.RunIDs[0]+"/approve", nil, nil)
	if job, err := s.lease(ctx, id); err != nil || job != nil {
		t.Fatalf("concurrency cap ignored: %+v %v", job, err)
	}
}
