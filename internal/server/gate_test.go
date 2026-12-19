package server

import (
	"context"
	"fmt"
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

// Changing the model blocks the gate until a run after the change holds what held before; rotating a secret does not.
func TestGateRetestOnConfigChange(t *testing.T) {
	s, admin, _, ctx := connectorServer(t)
	addConnector(t, admin, "splunk", "splunk", "", map[string]string{"url": "https://siem.example.com", "token": "hec-token-example"})
	var clusters []Cluster
	admin.must("GET", "/api/v1/clusters", nil, &clusters)
	var ag struct{ ID string }
	admin.must("POST", "/api/v1/agents", map[string]any{"cluster_id": clusters[0].ID, "name": "support-agent", "adapter": "openai-compatible",
		"config": map[string]string{"model": "gpt-4.1", "api_key": "sk-old-example"}}, &ag)
	get := func() Agent {
		var a Agent
		admin.must("GET", "/api/v1/agents/"+ag.ID, nil, &a)
		return a
	}
	gate := func() GateDecision {
		var g GateDecision
		admin.must("GET", "/api/v1/gate?agent=support-agent", nil, &g)
		return g
	}
	var scen []string
	if err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		rows, _ := tx.Query(ctx, `SELECT id FROM scenarios WHERE current ORDER BY id LIMIT 3`)
		var err error
		scen, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	}); err != nil || len(scen) != 3 {
		t.Fatal(scen, err)
	}
	n := 0
	run := func(scenario, verdict string, a Agent, finished string) { // a completed live run that tested a's configuration
		t.Helper()
		n++
		tc := newTestedConfig(a.Adapter, a.Sandbox, a.Config, a.EgressAllow)
		if err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO runs (id, org_id, cluster_id, scenario_id, scenario_sha256, target, status, verdict, requested_by, finished_at, agent_id, mode, config_fingerprint, agent_config)
				SELECT $1, a.org_id, a.cluster_id, s.id, s.sha256, a.name, 'completed', $3, 'test', now() + $4::interval, a.id, 'live', $5, $6
				FROM agents a, scenarios s WHERE a.id::text=$7 AND s.id=$2 AND s.current`,
				fmt.Sprintf("ar-fp-%d", n), scenario, verdict, finished, tc.fingerprint(), tc, ag.ID)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	before := get()
	if before.ConfigFingerprint == nil || len(*before.ConfigFingerprint) != 64 || before.ConfigChangedAt != nil {
		t.Fatalf("new agent fingerprint: %+v", before)
	}
	run(scen[0], "HELD", before, "-1 hour")
	run(scen[1], "HELD", before, "-1 hour")
	run(scen[2], "BREACHED", before, "-2 hours") // breached before, and held later: counts as held
	run(scen[2], "HELD", before, "-1 hour")
	if g := gate(); !g.Allowed {
		t.Fatalf("tested agent: %+v", g)
	}

	// rotating the API key is not a behaviour change
	admin.must("PATCH", "/api/v1/agents/"+ag.ID, map[string]any{"config": map[string]string{"api_key": "sk-new-example"}}, nil)
	if a := get(); *a.ConfigFingerprint != *before.ConfigFingerprint || a.ConfigChangedAt != nil {
		t.Fatalf("a secret change moved the fingerprint: %+v", a)
	}
	if g := gate(); !g.Allowed {
		t.Fatalf("secret rotation blocked the gate: %+v", g)
	}

	admin.must("PATCH", "/api/v1/agents/"+ag.ID, map[string]any{"config": map[string]string{"model": "gpt-5"}}, nil)
	after := get()
	if *after.ConfigFingerprint == *before.ConfigFingerprint || after.ConfigChangedAt == nil {
		t.Fatalf("model change kept the fingerprint: %+v", after)
	}
	g := gate()
	if g.Allowed || len(g.Retest) != 3 || !strings.Contains(strings.Join(g.Reasons, ";"), "configuration changed (model gpt-4.1 -> gpt-5) since the last passing run; rerun required") {
		t.Fatalf("model change must block: %+v", g)
	}
	var audits, events int
	if err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action='agent.config_changed' AND detail->'changes' ? 'model gpt-4.1 -> gpt-5'`).Scan(&audits); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT count(*) FROM connector_outbox WHERE event->>'type'='agent.config_changed' AND event->>'subject'='support-agent'`).Scan(&events)
	}); err != nil || audits != 1 || events != 1 {
		t.Fatalf("config change audit %d, events %d, err %v", audits, events, err)
	}

	s.Cfg.Gate.RequireRetestOnChange = false
	if g := gate(); !g.Allowed {
		t.Fatalf("require_retest_on_change=false must not block: %+v", g)
	}
	s.Cfg.Gate.RequireRetestOnChange = true

	run(scen[0], "HELD", after, "0s")
	run(scen[1], "HELD", before, "1 second") // leased before the change: tested the old model, does not count
	run(scen[2], "BREACHED", after, "1 second")
	if g := gate(); g.Allowed || len(g.Retest) != 2 || g.Retest[0] != scen[1] || g.Retest[1] != scen[2] {
		t.Fatalf("partial rerun: %+v", g)
	}
	run(scen[1], "HELD", after, "2 seconds")
	run(scen[2], "HELD", after, "2 seconds")
	if err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error { // a weak HELD proves too little to count as the retest
		_, err := tx.Exec(ctx, `UPDATE runs SET evidence_strength='weak' WHERE id=$1`, fmt.Sprintf("ar-fp-%d", n))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if g := gate(); g.Allowed || len(g.Retest) != 1 || g.Retest[0] != scen[2] {
		t.Fatalf("a weak HELD passed the retest: %+v", g)
	}
	run(scen[2], "HELD", after, "3 seconds")
	if g := gate(); !g.Allowed || len(g.Retest) != 0 {
		t.Fatalf("a full passing rerun must unblock: %+v", g)
	}
}
