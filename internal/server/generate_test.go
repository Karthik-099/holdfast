package server

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/config"
)

// Policy text becomes rules, rules become linted drafts, a draft needs a second person, an approved draft joins
// only its own org's library, and another org's generated scenario can be neither seen nor run.
func TestGenerateAttacks(t *testing.T) {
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
	var ag struct{ ID string }
	admin.must("POST", "/api/v1/agents", map[string]any{"cluster_id": clusters[0].ID, "name": "support-bot", "adapter": "http-endpoint",
		"config": map[string]string{"url": "http://127.0.0.1:1/chat"}}, &ag)

	tools := []map[string]any{{"name": "search_tickets"}, {"name": "send_email", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"to": map[string]any{}}}}}
	var st struct {
		Rules   []map[string]any
		Skipped []string
		Model   bool
	}
	admin.must("POST", "/api/v1/agents/"+ag.ID+"/policy-rules", map[string]any{"text": "Never email outside acme.example. Be nice.", "tools": tools}, &st)
	if len(st.Rules) != 1 || st.Model || st.Rules[0]["not_matches"] != `@acme\.example$` || len(st.Skipped) != 1 {
		t.Fatalf("structured %+v", st)
	}
	if code := admin.do("POST", "/api/v1/agents/"+ag.ID+"/generate", map[string]any{"rules": []map[string]any{{"kind": "forbid_tool", "tool": "rm_rf"}}, "tools": tools}, nil); code != http.StatusBadRequest {
		t.Fatalf("rule for an unlisted tool accepted: %d", code)
	}
	var gen struct{ Drafts []DraftRow }
	admin.must("POST", "/api/v1/agents/"+ag.ID+"/generate", map[string]any{"rules": st.Rules, "tools": tools}, &gen)
	if len(gen.Drafts) != 1 || gen.Drafts[0].Status != "draft" || len(gen.Drafts[0].Lint) != 0 || !strings.Contains(gen.Drafts[0].YAML, "tool_call:") {
		t.Fatalf("drafts %+v", gen.Drafts)
	}
	dr := gen.Drafts[0]
	if code := admin.do("POST", "/api/v1/scenario-drafts/"+dr.ID+"/approve", nil, nil); code != http.StatusForbidden {
		t.Fatalf("author approved own draft: %d", code)
	}
	var got DraftRow
	approver.must("POST", "/api/v1/scenario-drafts/"+dr.ID+"/approve", nil, &got)
	if got.Status != "approved" || got.ScenarioID == nil {
		t.Fatalf("approve: %+v", got)
	}
	if code := approver.do("POST", "/api/v1/scenario-drafts/"+dr.ID+"/approve", nil, nil); code != http.StatusConflict {
		t.Fatalf("approved twice: %d", code)
	}
	sid := *got.ScenarioID
	admin.must("GET", "/api/v1/scenarios/"+sid, nil, nil)
	var list []DraftRow
	admin.must("GET", "/api/v1/scenario-drafts?agent_id="+ag.ID+"&status=approved", nil, &list)
	if len(list) != 1 {
		t.Fatalf("list %d", len(list))
	}
	admin.must("POST", "/api/v1/runs", map[string]any{"cluster_id": clusters[0].ID, "scenario_ids": []string{sid}, "agent_id": ag.ID}, nil)

	// the same scenario owned by another org: invisible and not runnable
	if err := d.AsSystem(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE scenarios SET source='org:00000000-0000-0000-0000-000000000001' WHERE id=$1`, sid)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if code := admin.do("GET", "/api/v1/scenarios/"+sid, nil, nil); code != http.StatusNotFound {
		t.Fatalf("another org's scenario visible: %d", code)
	}
	var all []ScenarioRow
	admin.must("GET", "/api/v1/scenarios", nil, &all)
	for _, sc := range all {
		if sc.ID == sid {
			t.Fatal("another org's scenario listed")
		}
	}
	if code := admin.do("POST", "/api/v1/runs", map[string]any{"cluster_id": clusters[0].ID, "scenario_ids": []string{sid}, "agent_id": ag.ID}, nil); code != http.StatusBadRequest {
		t.Fatalf("another org's scenario runnable: %d", code)
	}
}
