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
	"github.com/Karthik-099/holdfast/internal/runner"
	"github.com/Karthik-099/holdfast/pkg/fixplan"
)

// TestFixLoop: breach -> fix proposals -> a guard fix that does not stop the attack fails verification -> an egress
// fix whose rerun HOLDS verifies, and the finding closes as fixed_verified with both attestations. Also: guard rules
// reach the guard policy, approval-firewall rules reach approval checks, and a production fix needs four eyes.
func TestFixLoop(t *testing.T) {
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
	rn, err := runner.New(ctx, runnerConfig(ts.URL, "hfe_test", t.TempDir()), log)
	if err != nil {
		t.Fatal(err)
	}
	go rn.Run(ctx)

	admin := newClient(t, ts.URL)
	admin.login("admin@acme.test", adminPW)
	admin.must("POST", "/api/v1/users", map[string]any{"email": "viewer@acme.test", "name": "V", "password": adminPW, "role": "viewer"}, nil)
	admin.must("POST", "/api/v1/users", map[string]any{"email": "approver@acme.test", "name": "A", "password": adminPW, "role": "approver"}, nil)
	viewer, approver := newClient(t, ts.URL), newClient(t, ts.URL)
	viewer.login("viewer@acme.test", adminPW)
	approver.login("approver@acme.test", adminPW)

	var clusters []Cluster
	admin.must("GET", "/api/v1/clusters", nil, &clusters)
	var created struct {
		RunIDs []string `json:"run_ids"`
	}
	admin.must("POST", "/api/v1/runs", map[string]any{"cluster_id": clusters[0].ID, "scenario_ids": []string{"HF-2026-0002"}, "target": "sim/agent"}, &created)
	admin.must("POST", "/api/v1/runs/"+created.RunIDs[0]+"/approve", nil, nil)
	breach := admin.waitRun(created.RunIDs[0])
	if *breach.Verdict != "BREACHED" {
		t.Fatalf("setup: %s", *breach.Verdict)
	}
	var fs []Finding
	admin.must("GET", "/api/v1/findings", nil, &fs)
	f := fs[0]

	var fixes struct {
		Finding     Finding            `json:"finding"`
		BreachRunID string             `json:"breach_run_id"`
		Proposals   []fixplan.Proposal `json:"proposals"`
		Applied     []Fix              `json:"applied"`
	}
	admin.must("GET", "/api/v1/findings/"+f.ID+"/fixes", nil, &fixes)
	if fixes.BreachRunID != breach.ID || len(fixes.Applied) != 0 {
		t.Fatalf("fixes: %+v", fixes)
	}
	find := func(kind, ruleKind string) fixplan.Proposal {
		for _, p := range fixes.Proposals {
			if p.Kind == kind && (ruleKind == "" || len(p.Guard) > 0 && p.Guard[0].Kind == ruleKind) {
				return p
			}
		}
		t.Fatalf("no %s %s proposal in %+v", kind, ruleKind, fixes.Proposals)
		return fixplan.Proposal{}
	}
	block, egress, appr, dlp := find("guard", "block_pattern"), find("egress", ""), find("approval", ""), find("dlp", "")
	base := "/api/v1/findings/" + f.ID + "/fixes/"

	// roles: a viewer cannot apply; DLP needs external=true
	if code := viewer.do("POST", base+block.Key+"/apply", map[string]any{}, nil); code != 403 {
		t.Fatalf("viewer apply: %d", code)
	}
	if code := admin.do("POST", base+dlp.Key+"/apply", map[string]any{}, nil); code != 400 {
		t.Fatalf("dlp without external: %d", code)
	}

	// guard fix: a mitigation, applied at once (not production), served to holdfast guard, and its verification rerun
	// queued automatically; the simulated rerun still breaches, so the fix is ineffective but the rule is kept for a person
	var g Fix
	admin.must("POST", base+block.Key+"/apply", map[string]any{}, &g)
	if g.Status != "verifying" || len(g.VerifyRunIDs) != 1 || !strings.HasSuffix(g.BeforeAttestation, breach.ID+"/attestation") {
		t.Fatalf("guard apply: %+v", g)
	}
	if code := admin.do("POST", base+block.Key+"/apply", map[string]any{}, nil); code != 409 {
		t.Fatalf("double apply: %d", code)
	}
	var pol struct {
		BlockPatterns []string `json:"block_patterns"`
		DenyTools     []string `json:"deny_tools"`
	}
	admin.must("GET", "/api/v1/guard/policy?agent=sim/agent", nil, &pol)
	if len(pol.BlockPatterns) != 1 || pol.BlockPatterns[0] != block.Guard[0].Value {
		t.Fatalf("guard policy: %+v", pol)
	}
	verify := func(key string) Fix {
		var v struct {
			RunIDs []string `json:"run_ids"`
			Fix    Fix      `json:"fix"`
		}
		admin.must("POST", base+key+"/verify", nil, &v)
		if v.Fix.Status != "verifying" {
			t.Fatalf("verify: %+v", v.Fix)
		}
		admin.must("POST", "/api/v1/runs/"+v.RunIDs[0]+"/approve", nil, nil)
		admin.waitRun(v.RunIDs[0])
		admin.must("GET", "/api/v1/findings/"+f.ID+"/fixes", nil, &fixes)
		for _, x := range fixes.Applied {
			if x.FixKey == key {
				return x
			}
		}
		t.Fatal("fix vanished")
		return Fix{}
	}
	var rules []GuardRule
	admin.must("GET", "/api/v1/guard/rules?agent=sim/agent", nil, &rules)
	if len(rules) != 1 || rules[0].Mitigation == nil || *rules[0].Mitigation != "verifying" || *rules[0].FindingID != f.ID {
		t.Fatalf("guard rule mitigation: %+v", rules)
	}
	admin.must("POST", "/api/v1/runs/"+g.VerifyRunIDs[0]+"/approve", nil, nil)
	admin.waitRun(g.VerifyRunIDs[0])
	admin.must("GET", "/api/v1/findings/"+f.ID+"/fixes", nil, &fixes)
	if x := fixes.Applied[0]; x.Status != "failed" || x.AfterRunID != nil {
		t.Fatalf("guard fix should fail verification against a simulated target: %+v", x)
	}
	admin.must("GET", "/api/v1/guard/policy?agent=sim/agent", nil, &pol)
	admin.must("GET", "/api/v1/findings", nil, &fs)
	if len(pol.BlockPatterns) != 1 || fs[0].Status != "open" || fs[0].Mitigation == nil || *fs[0].Mitigation != "failed" {
		t.Fatalf("ineffective mitigation must keep its rule and the finding open: policy %+v finding %+v", pol, fs[0])
	}
	if countAudit(t, d, "guard_rule.rollback") != 0 || countAudit(t, d, "finding.fix.failed") != 1 {
		t.Fatal("audit: a failed fix is recorded and no rule is retired automatically")
	}

	// egress fix: an empty allow-list would allow everything, the breach host is refused, then a real list holds
	if code := admin.do("POST", base+egress.Key+"/apply", map[string]any{}, nil); code != 400 {
		t.Fatalf("empty egress: %d", code)
	}
	var e Fix
	admin.must("POST", base+egress.Key+"/apply", map[string]any{"egress_allow": []string{"api.anthropic.com"}}, &e)
	got := verify(egress.Key)
	if got.Status != "verified" || got.AfterRunID == nil || got.AfterAttestation == nil || *got.AfterAttestation != "/api/v1/runs/"+*got.AfterRunID+"/attestation" {
		t.Fatalf("egress fix not verified: %+v", got)
	}
	admin.must("GET", "/api/v1/findings", nil, &fs)
	if fs[0].Status != "fixed" || fs[0].Resolution != "fixed_verified" || *fs[0].FixedRunID != *got.AfterRunID {
		t.Fatalf("finding not fixed_verified: %+v", fs[0])
	}

	// approval-firewall fix reaches approval checks
	admin.must("POST", base+appr.Key+"/apply", map[string]any{}, nil)
	host := appr.Guard[0].Value
	var rep struct {
		Decision string `json:"decision"`
	}
	admin.must("POST", "/api/v1/approvals/check", map[string]any{"allow_hosts": []string{host},
		"actions": []map[string]any{{"id": "1", "operation": "http_post", "args": map[string]any{"url": "http://" + host + "/x"}}}}, &rep)
	if rep.Decision != "block" {
		t.Fatalf("approval rule not applied: %+v", rep)
	}

	// four eyes: a pending production fix cannot be approved by the person who applied it
	var fixID string
	if err := d.AsSystem(ctx, func(tx pgx.Tx) error {
		var orgID string
		if err := tx.QueryRow(ctx, `SELECT org_id::text FROM findings WHERE id::text=$1`, f.ID).Scan(&orgID); err != nil {
			return err
		}
		var rid string
		if err := tx.QueryRow(ctx, `INSERT INTO guard_rules (org_id, agent, kind, value, status, created_by) VALUES ($1,'sim/agent','deny_tool','refund','pending','admin@acme.test') RETURNING id::text`, orgID).Scan(&rid); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `INSERT INTO finding_fixes (org_id, finding_id, fix_key, kind, title, spec, status, apply_ref, before_run_id, applied_by)
			VALUES ($1,$2,'guard-deny-prod','guard','t','{}','pending_approval',jsonb_build_object('guard_rule_ids', jsonb_build_array($3::text)),$4,'admin@acme.test') RETURNING id::text`,
			orgID, f.ID, rid, breach.ID).Scan(&fixID)
	}); err != nil {
		t.Fatal(err)
	}
	if code := admin.do("POST", base+"guard-deny-prod/verify", nil, nil); code != 409 {
		t.Fatalf("verify before approval: %d", code)
	}
	if code := admin.do("POST", base+"guard-deny-prod/approve", map[string]any{}, nil); code != 403 {
		t.Fatalf("self-approval: %d", code)
	}
	var ok Fix
	approver.must("POST", base+"guard-deny-prod/approve", map[string]any{}, &ok)
	admin.must("GET", "/api/v1/guard/policy?agent=sim/agent", nil, &pol)
	if ok.Status != "verifying" || len(ok.VerifyRunIDs) != 1 || *ok.ApprovedBy != "approver@acme.test" || len(pol.DenyTools) != 1 || pol.DenyTools[0] != "refund" {
		t.Fatalf("approved fix: %+v policy %+v", ok, pol)
	}
	admin.must("GET", "/api/v1/guard/rules?agent=sim/agent", nil, &rules)
	if len(rules) < 3 {
		t.Fatalf("rules: %+v", rules)
	}
	admin.must("DELETE", "/api/v1/guard/rules/"+rules[0].ID, nil, nil)
	checkAuditChain(t, d)
}
