package server

import (
	"context"
	"io"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/config"
)

// An open critical finding blocks the agent in CI and at Kubernetes admission; warn mode admits with a warning.
func TestDeploymentGate(t *testing.T) {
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
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	admin := newClient(t, ts.URL)
	admin.login("admin@acme.test", adminPW)
	var clusters []Cluster
	admin.must("GET", "/api/v1/clusters", nil, &clusters)
	var ag struct{ ID string }
	admin.must("POST", "/api/v1/agents", map[string]any{"cluster_id": clusters[0].ID, "name": "support-agent", "adapter": "http-endpoint",
		"config": map[string]string{"url": "http://127.0.0.1:1/chat"}}, &ag)

	check := func() GateDecision {
		var g GateDecision
		admin.must("GET", "/api/v1/gate?agent=support-agent", nil, &g)
		return g
	}
	if g := check(); !g.Allowed || !g.Known {
		t.Fatalf("clean agent: %+v", g)
	}
	if err := d.AsSystem(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO findings (org_id, subject, agent_id, scenario_id, severity, first_run_id, last_run_id)
			SELECT org_id, name, id, 'HF-2026-0003', 'critical', 'r1', 'r1' FROM agents WHERE id::text=$1`, ag.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if g := check(); g.Allowed || len(g.Blocking) != 1 {
		t.Fatalf("critical finding must block: %+v", g)
	}
	var unknown GateDecision
	admin.must("GET", "/api/v1/gate?agent=other", nil, &unknown)
	if !unknown.Allowed || unknown.Known {
		t.Fatalf("unregistered workloads pass: %+v", unknown)
	}

	var tok struct{ Path string }
	admin.must("POST", "/api/v1/clusters/"+clusters[0].ID+"/gate-token", nil, &tok)
	review := func(name, label string) admissionResponse {
		var out admissionReview
		obj := map[string]any{"kind": "Deployment", "metadata": map[string]any{"name": name},
			"spec": map[string]any{"template": map[string]any{"metadata": map[string]any{"labels": map[string]string{AgentLabel: label}}}}}
		hook := newClient(t, ts.URL)
		hook.must("POST", tok.Path, map[string]any{"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview",
			// fields a real API server sends that the gate ignores: decoding must not reject them
			"request": map[string]any{"uid": "u1", "operation": "CREATE", "object": obj, "oldObject": nil, "dryRun": false,
				"kind": map[string]string{"group": "apps", "version": "v1", "kind": "Deployment"}, "namespace": "ai",
				"resource": map[string]string{"group": "apps", "version": "v1", "resource": "deployments"},
				"userInfo": map[string]any{"username": "system:serviceaccount:argocd:argocd-application-controller"}}}, &out)
		return *out.Response
	}
	if r := review("web", "support-agent"); r.Allowed || r.UID != "u1" || !strings.Contains(r.Status.Message, "HF-2026-0003") {
		t.Fatalf("labelled agent deployment must be denied: %+v", r)
	}
	if r := review("billing", ""); !r.Allowed {
		t.Fatalf("other workloads pass: %+v", r)
	}
	s.Cfg.Gate.Mode = "warn"
	if r := review("support-agent", ""); !r.Allowed || len(r.Warnings) != 1 {
		t.Fatalf("warn mode admits with a warning: %+v", r)
	}
	if code := newClient(t, ts.URL).do("POST", "/gate/v1/hfg_wrong/admission", map[string]any{"request": map[string]any{"uid": "x"}}, nil); code != 401 {
		t.Fatalf("bad gate token: %d", code)
	}
}
