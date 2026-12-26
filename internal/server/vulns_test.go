package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/config"
)

// fictional advisory: vLLM below 0.6.4 deserialises untrusted input (the id is obviously not a real CVE)
const testVuln = `INSERT INTO intel_items (id, sources, title, summary, severity, cvss, packages, tags)
VALUES ('CVE-2099-0101', '{osv}', 'vLLM remote code execution through pickle deserialization', 'Fictional advisory for tests.', 'high', 8.8,
  '[{"ecosystem":"PyPI","name":"vllm","fixed":["0.6.4"],"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0.6.4"}]}]}]', '{model-serving}')`

func vulnServer(t *testing.T) (*Server, *httptest.Server, string, string) {
	t.Helper()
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
	t.Cleanup(ts.Close)
	var org, cluster string
	err = d.AsSystem(ctx, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT o.id::text, c.id::text FROM orgs o JOIN clusters c ON c.org_id=o.id`).Scan(&org, &cluster); err != nil {
			return err
		}
		var integ string
		if err := tx.QueryRow(ctx, `INSERT INTO integrations (org_id, cluster_id, provider, name, created_by) VALUES ($1,$2,'kubernetes','prod','test') RETURNING id::text`,
			org, cluster).Scan(&integ); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO targets (org_id, cluster_id, integration_id, provider, kind, name, ref, attributes) VALUES
			($1,$2,$3,'kubernetes','k8s-ai-service','ai/vllm','ai/vllm','{"product":"vLLM","images":["registry.holdfast.test/ai/vllm-openai:v0.6.3"],"namespace":"ai"}'),
			($1,$2,$3,'kubernetes','k8s-ai-service','ai/vllm-new','ai/vllm-new','{"product":"vLLM","images":["registry.holdfast.test/ai/vllm-openai:v0.7.0"]}')`,
			org, cluster, integ); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, testVuln)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return s, ts, org, cluster
}

func TestVulnMatchLifecycleAndRBAC(t *testing.T) {
	s, ts, org, cluster := vulnServer(t)
	ctx := context.Background()
	admin := newClient(t, ts.URL)
	admin.login("admin@acme.test", adminPW)
	admin.must("POST", "/api/v1/notifiers", map[string]any{"name": "ops", "url": "https://hooks.example.com/x"}, nil)
	for _, u := range []struct{ email, role string }{{"op@acme.test", "operator"}, {"viewer@acme.test", "viewer"}, {"appr@acme.test", "approver"}} {
		admin.must("POST", "/api/v1/users", map[string]any{"email": u.email, "name": u.role, "password": adminPW, "role": u.role}, nil)
	}
	op, viewer, appr := newClient(t, ts.URL), newClient(t, ts.URL), newClient(t, ts.URL)
	op.login("op@acme.test", adminPW)
	viewer.login("viewer@acme.test", adminPW)
	appr.login("appr@acme.test", adminPW)

	n, err := s.MatchVulns(ctx)
	if err != nil || n != 1 {
		t.Fatalf("want 1 match (only the affected image tag), got %d %v", n, err)
	}
	if n, _ := s.MatchVulns(ctx); n != 0 {
		t.Fatalf("matching is idempotent, got %d new", n)
	}
	var list []VulnMatch
	viewer.must("GET", "/api/v1/vulns/matches", nil, &list)
	if len(list) != 1 || list[0].AssetRef != "registry.holdfast.test/ai/vllm-openai:v0.6.3" || !list[0].Confirmed || list[0].Status != "new" || list[0].DueAt == nil {
		t.Fatalf("matches: %+v", list)
	}
	id := list[0].ID
	var detail struct {
		Match VulnMatch `json:"match"`
	}
	viewer.must("GET", "/api/v1/vulns/matches/"+id, nil, &detail)
	var drafts []struct{ Kind string }
	_ = json.Unmarshal(detail.Match.Drafts, &drafts)
	if len(drafts) < 2 || drafts[0].Kind != "kyverno" || drafts[1].Kind != "gatekeeper" {
		t.Fatalf("drafts: %s", detail.Match.Drafts)
	}
	var plan struct{ Scenarios []string }
	_ = json.Unmarshal(detail.Match.TestPlan, &plan)
	if len(plan.Scenarios) == 0 {
		t.Fatalf("test plan: %s", detail.Match.TestPlan)
	}
	var outbox int
	_ = s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE payload->>'type' = 'holdfast.vuln.matched'`).Scan(&outbox)
	})
	if outbox != 1 {
		t.Fatalf("notifier should get the new match, outbox has %d", outbox)
	}

	// RBAC: viewers cannot write; operators triage but cannot accept risk or approve policies by default
	if code := viewer.do("PATCH", "/api/v1/vulns/matches/"+id, map[string]any{"status": "triaged"}, nil); code != http.StatusForbidden {
		t.Fatalf("viewer triage: %d", code)
	}
	op.must("PATCH", "/api/v1/vulns/matches/"+id, map[string]any{"status": "triaged", "team": "ml-platform"}, nil)
	if code := op.do("PATCH", "/api/v1/vulns/matches/"+id, map[string]any{"status": "accepted"}, nil); code != http.StatusForbidden {
		t.Fatalf("operator accept risk: %d", code)
	}
	if code := op.do("POST", "/api/v1/vulns/matches/"+id+"/policy", map[string]any{"decision": "approve"}, nil); code != http.StatusForbidden {
		t.Fatalf("operator approve policy: %d", code)
	}
	if code := op.do("PATCH", "/api/v1/vulns/matches/"+id, map[string]any{"status": "mitigated"}, nil); code != http.StatusBadRequest {
		t.Fatalf("mitigated is evidence-only: %d", code)
	}
	// the org can remove operators from testing
	if code := admin.do("PUT", "/api/v1/vulns/settings", map[string]any{"roles": map[string][]string{"vuln.run_test": {"viewer"}}}, nil); code != http.StatusBadRequest {
		t.Fatalf("read-only roles cannot be granted actions: %d", code)
	}
	if code := op.do("PUT", "/api/v1/vulns/settings", map[string]any{"roles": map[string][]string{}}, nil); code != http.StatusForbidden {
		t.Fatalf("only admins change the mapping: %d", code)
	}
	admin.must("PUT", "/api/v1/vulns/settings", map[string]any{"roles": map[string][]string{"vuln.run_test": {"approver"}}, "default_team": "secops"}, nil)
	req := map[string]any{"cluster_id": cluster, "target": "sim/agent"}
	if code := op.do("POST", "/api/v1/vulns/matches/"+id+"/test", req, nil); code != http.StatusForbidden {
		t.Fatalf("operator test after mapping change: %d", code)
	}
	var denied int
	_ = s.DB.InOrg(ctx, org, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action='vuln.denied'`).Scan(&denied)
	})
	if denied != 3 { // accept risk, approve policy, run test; route-level role checks refuse before the mapping is consulted
		t.Fatalf("every denial is audited, got %d", denied)
	}
	appr.must("POST", "/api/v1/vulns/matches/"+id+"/policy", map[string]any{"decision": "approve"}, nil)
	var created struct {
		RunIDs []string `json:"run_ids"`
	}
	if code := appr.do("POST", "/api/v1/vulns/matches/"+id+"/test", map[string]any{"cluster_id": cluster, "target": "sim/agent", "scenario_ids": []string{"HF-2026-9999"}}, nil); code != http.StatusBadRequest {
		t.Fatalf("only scenarios in the plan: %d", code)
	}
	appr.must("POST", "/api/v1/vulns/matches/"+id+"/test", req, &created)
	viewer.must("GET", "/api/v1/vulns/matches/"+id, nil, &detail)
	if detail.Match.Status != "testing" || detail.Match.PolicyStatus != "approved" || len(created.RunIDs) != len(plan.Scenarios) {
		t.Fatalf("after test request: %+v", detail.Match)
	}
	var run Run
	appr.must("GET", "/api/v1/runs/"+created.RunIDs[0], nil, &run)
	if run.Status != "awaiting_approval" {
		t.Fatalf("test runs go through approval: %s", run.Status)
	}

	// every run must hold for the request to be mitigated: an INCONCLUSIVE run or a weak HELD keeps it in testing
	err = s.DB.InOrg(ctx, org, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE runs SET status='failed', verdict='INCONCLUSIVE' WHERE id = ANY($1)`, created.RunIDs); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE runs SET status='completed', verdict='HELD', evidence_strength='weak' WHERE id=$1`, created.RunIDs[0])
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	settle := func(verdict string) {
		err := s.DB.InOrg(ctx, org, func(tx pgx.Tx) error {
			if verdict != "" {
				if _, err := tx.Exec(ctx, `UPDATE runs SET status='completed', verdict=$2, evidence_strength=NULL WHERE id = ANY($1)`, created.RunIDs, verdict); err != nil {
					return err
				}
			}
			return s.settleVulnTests(ctx, tx, org, created.RunIDs[0])
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	settle("")
	if viewer.must("GET", "/api/v1/vulns/matches/"+id, nil, &detail); detail.Match.Status != "testing" {
		t.Fatalf("a weak HELD (with INCONCLUSIVE runs) mitigated the match: %+v", detail.Match)
	}
	settle("HELD")
	viewer.must("GET", "/api/v1/vulns/matches/"+id, nil, &detail)
	if detail.Match.Status != "mitigated" || detail.Match.TestResult == nil || *detail.Match.TestResult != "HELD" {
		t.Fatalf("after HELD: %+v", detail.Match)
	}
	settle("BREACHED")
	viewer.must("GET", "/api/v1/vulns/matches/"+id, nil, &detail)
	if detail.Match.Status != "triaged" || *detail.Match.TestResult != "BREACHED" {
		t.Fatalf("after BREACHED: %+v", detail.Match)
	}

	// overdue requests escalate once
	_ = s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE vuln_matches SET due_at = now() - interval '1 day'`)
		return err
	})
	if n, err := s.EscalateVulns(ctx); n != 1 || err != nil {
		t.Fatalf("escalate: %d %v", n, err)
	}
	if n, _ := s.EscalateVulns(ctx); n != 0 {
		t.Fatalf("escalation repeats: %d", n)
	}
}

func TestScannerImports(t *testing.T) {
	s, ts, _, _ := vulnServer(t)
	op := newClient(t, ts.URL)
	admin := newClient(t, ts.URL)
	admin.login("admin@acme.test", adminPW)
	admin.must("POST", "/api/v1/users", map[string]any{"email": "op@acme.test", "name": "op", "password": adminPW, "role": "operator"}, nil)
	op.login("op@acme.test", adminPW)
	read := func(name string) string {
		b, err := os.ReadFile("../../pkg/scanimport/testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	var res struct {
		Total, New, Closed int
	}
	zap := read("zap.json")
	op.must("POST", "/api/v1/imports", map[string]any{"format": "zap", "filename": "zap.json", "content": zap}, &res)
	if res.Total != 3 || res.New != 3 {
		t.Fatalf("first import: %+v", res)
	}
	// the same host scanned again without the SSRF: the SSRF is fixed, the rest are seen again
	var doc map[string]any
	_ = json.Unmarshal([]byte(zap), &doc)
	site := doc["site"].([]any)[0].(map[string]any)
	site["alerts"] = site["alerts"].([]any)[1:]
	b, _ := json.Marshal(doc)
	op.must("POST", "/api/v1/imports", map[string]any{"format": "zap", "content": string(b)}, &res)
	if res.Total != 2 || res.New != 0 || res.Closed != 1 {
		t.Fatalf("second import: %+v", res)
	}
	var fs []ScanFinding
	op.must("GET", "/api/v1/imports/findings?ai=true", nil, &fs)
	if len(fs) != 1 || fs[0].Status != "fixed" || len(fs[0].Scenarios) == 0 {
		t.Fatalf("AI findings: %+v", fs)
	}
	if code := op.do("POST", "/api/v1/imports", map[string]any{"format": "burp", "content": read("xxe.xml")}, nil); code != http.StatusBadRequest {
		t.Fatalf("XXE report: %d", code)
	}
	if code := op.do("POST", "/api/v1/imports", map[string]any{"format": "zap", "agent_id": "00000000-0000-0000-0000-000000000000", "content": zap}, nil); code != http.StatusBadRequest {
		t.Fatalf("unknown agent: %d", code)
	}
	// a Trivy report adds the image's packages to the inventory, which the feed then matches
	trivy := strings.ReplaceAll(read("trivy.json"), "CVE-2099-0003", "CVE-2099-0103")
	op.must("POST", "/api/v1/imports", map[string]any{"format": "trivy", "content": trivy}, &res)
	var list []VulnMatch
	op.must("GET", "/api/v1/vulns/matches?vuln=CVE-2099-0101", nil, &list)
	kinds := map[string]bool{}
	for _, m := range list {
		kinds[m.AssetKind] = true
	}
	if !kinds["package"] {
		t.Fatalf("the vllm package Trivy found in an image should match: %+v", list)
	}
	// holdfast scan model --json: the critical pickle and the clean safetensors header both land
	op.must("POST", "/api/v1/imports", map[string]any{"format": "modelscan", "content": read("modelscan.json")}, &res)
	if res.Total != 2 || res.New != 2 {
		t.Fatalf("modelscan import: %+v", res)
	}
	// a clean re-scan of the same repository has no findings, yet still closes that repository's old ones
	op.must("POST", "/api/v1/imports", map[string]any{"format": "modelscan", "content": `{"repo_id":"acme-support-models","files":[{"path":"models/a.safetensors","format":"safetensors","size":1}],"findings":[]}`}, &res)
	if res.Total != 0 || res.Closed != 2 {
		t.Fatalf("clean modelscan re-import: %+v", res)
	}
	_ = s
}

// A conditional feed (KEV) is fetched with its stored validators, so an unchanged catalog costs one 304; EPSS
// enriches the stored CVEs; matching runs after every sync.
func TestIntelSyncConditionalAndEPSS(t *testing.T) {
	d := testDB(t)
	ctx := context.Background()
	var kevCalls, notModified int
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/kev":
			kevCalls++
			if r.Header.Get("If-None-Match") == `"k1"` {
				notModified++
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", `"k1"`)
			_, _ = io.WriteString(w, `{"vulnerabilities":[{"cveID":"CVE-2099-0201","vendorProject":"Ollama","product":"Ollama","vulnerabilityName":"Fictional Ollama flaw",
				"dateAdded":"2026-12-01","dueDate":"2026-12-22","knownRansomwareCampaignUse":"Unknown"}]}`)
		case "/epss":
			_, _ = io.WriteString(w, `{"data":[{"cve":"CVE-2099-0201","epss":"0.420000000","percentile":"0.970000000","date":"2026-12-18"}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer feed.Close()
	cfg := testConfig()
	cfg.Intel.Enabled = true
	cfg.Intel.WatchlistFile = "../../content/intel/watchlist.yaml"
	cfg.Intel.NVD.Enabled, cfg.Intel.OSV.Enabled, cfg.Intel.GHSA.Enabled = false, false, false
	cfg.Intel.KEV.URL, cfg.Intel.EPSS.BaseURL = feed.URL+"/kev", feed.URL+"/epss"
	s, err := New(d, slog.New(slog.NewTextHandler(io.Discard, nil)), cfg)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		rs, err := s.SyncIntel(ctx, false)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rs {
			if r.Error != "" {
				t.Fatalf("sync %d: %+v", i, rs)
			}
		}
		if i == 0 { // let the second sync be due
			_, _ = d.Pool.Exec(ctx, `UPDATE intel_sync SET last_success = now() - interval '1 day'`)
		}
	}
	if kevCalls != 2 || notModified != 1 {
		t.Fatalf("kev calls %d, 304s %d", kevCalls, notModified)
	}
	var epss float64
	if err := d.AsSystem(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT epss::float8 FROM intel_items WHERE id='CVE-2099-0201'`).Scan(&epss)
	}); err != nil || epss != 0.42 {
		t.Fatalf("epss %v %v", epss, err)
	}
}
