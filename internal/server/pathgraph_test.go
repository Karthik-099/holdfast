package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/runnerapi"
	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/paths"
)

// seedPathOrg gives an org a ticket-reading agent whose pod's service account may read Secrets in its namespace.
func seedPathOrg(t *testing.T, tx pgx.Tx, org, cluster, token string) {
	t.Helper()
	ctx := context.Background()
	var integ, agent string
	if err := tx.QueryRow(ctx, `INSERT INTO integrations (org_id, cluster_id, provider, name, created_by) VALUES ($1,$2,'kubernetes','k8s','t') RETURNING id::text`, org, cluster).Scan(&integ); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(ctx, `INSERT INTO agents (org_id, cluster_id, name, adapter, created_by) VALUES ($1,$2,'support/support-bot','endpoint','t') RETURNING id::text`, org, cluster).Scan(&agent); err != nil {
		t.Fatal(err)
	}
	attrs := `{"namespace":"support","service_account":"support-bot","permissions":[{"identity":"k8s:support/support-bot","actions":["get secrets"],"resource":"namespace support","via":"Role reader","risk":"high"}]}`
	if _, err := tx.Exec(ctx, `INSERT INTO targets (org_id, cluster_id, integration_id, provider, kind, name, ref, attributes, findings)
		VALUES ($1,$2,$3,'kubernetes','k8s-deployment','support/support-bot','deployment/support/support-bot',$4,'[{"rule":"k8s/sa-token-mounted","severity":"medium","title":"x"}]')`,
		org, cluster, integ, attrs); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO tripwires (org_id, name, kind, token, created_by, agent_id) VALUES ($1,'ticket-watch','ticket',$2,'t',$3)`, org, token, agent); err != nil {
		t.Fatal(err)
	}
}

func TestAttackPathsAPI(t *testing.T) {
	e := killswitchServer(t)
	ctx := context.Background()
	var otherOrg string
	if err := e.s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		var org, other, otherCluster string
		if err := tx.QueryRow(ctx, `SELECT org_id::text FROM clusters WHERE id::text=$1`, e.cluster).Scan(&org); err != nil {
			return err
		}
		seedPathOrg(t, tx, org, e.cluster, "tok-acme")
		if err := tx.QueryRow(ctx, `INSERT INTO orgs (name) VALUES ('Globex') RETURNING id::text`).Scan(&other); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO clusters (org_id, name) VALUES ($1,'theirs') RETURNING id::text`, other).Scan(&otherCluster); err != nil {
			return err
		}
		seedPathOrg(t, tx, other, otherCluster, "tok-globex")
		otherOrg = other
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	var list []PathSummary
	e.admin.must("GET", "/api/v1/paths", nil, &list)
	if len(list) != 1 || list[0].Target != "Secrets in namespace support" || list[0].Verdict != paths.PotentiallyExploitable || list[0].Steps != 4 || list[0].Source != "holdfast" {
		t.Fatalf("paths: %+v", list)
	}
	// another org's identical path is never visible
	var theirs []paths.Path
	if err := e.s.DB.InOrg(ctx, otherOrg, func(tx pgx.Tx) (err error) { theirs, err = attackPaths(ctx, tx); return err }); err != nil || len(theirs) != 1 {
		t.Fatalf("other org: %d %v", len(theirs), err)
	}
	if theirs[0].ID == list[0].ID {
		t.Fatal("two orgs' paths share an id")
	}
	if code := e.admin.do("GET", "/api/v1/paths/"+theirs[0].ID, nil, nil); code != 404 {
		t.Fatalf("other org's path: %d", code)
	}
	var d PathDetail
	e.admin.must("GET", "/api/v1/paths/"+list[0].ID, nil, &d)
	last := d.Edges[len(d.Edges)-1]
	if last.TechniqueID != "hf.k8s.credential_access.002" || last.Status != paths.Possible || last.Sigma == "" || last.D3FENDID == "" || d.Edges[0].TripwireKind != "ticket" {
		t.Fatalf("detail edge: %+v", last)
	}

	// ask the cloud: one check_access task for the one POSSIBLE hop the cloud can answer
	var queued struct {
		Queued  int `json:"queued"`
		Skipped []struct{ Edge, Reason string }
	}
	e.admin.must("POST", "/api/v1/paths/"+list[0].ID+"/check", nil, &queued)
	if queued.Queued != 1 || len(queued.Skipped) != 2 { // the AI entry and tool-abuse hops are proven in the twin, not asked
		t.Fatalf("check: %+v", queued)
	}
	var l runnerapi.Lease
	e.runner(t, "/lease", e.runnerToken, runnerapi.LeaseRequest{}, &l, 200)
	if l.Task == nil || l.Task.Kind != "check_access" || l.Task.Check == nil || l.Task.Check.Identity != "system:serviceaccount:support:support-bot" ||
		l.Task.Check.Action != "get secrets" || l.Task.Check.Namespace != "support" {
		t.Fatalf("lease: %+v", l.Task)
	}
	ck := *l.Task.Check
	hop := func(c runnerapi.AccessCheck, key *ecdsa.PrivateKey, decision string) *evidence.Envelope {
		env, err := evidence.SignAccessCheck(evidence.AccessCheck{CheckID: c.ID, ClusterID: e.cluster, Provider: "kubernetes", API: "SubjectAccessReview", Identity: c.Identity,
			Action: c.Action, Resource: c.Resource, Namespace: c.Namespace, Name: c.Name, Decision: decision, Reason: "RBAC: Role reader", TechniqueID: c.TechniqueID, Edge: c.Edge, CheckedAt: time.Now()}, key)
		if err != nil {
			t.Fatal(err)
		}
		return env
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	forged := ck
	forged.Action = "list secrets"
	for _, env := range []*evidence.Envelope{hop(ck, other, "allowed"), hop(forged, e.key, "allowed"), hop(ck, e.key, "maybe")} { // other key, other check, no decision
		e.runner(t, "/tasks/"+l.Task.ID+"/result", e.runnerToken, runnerapi.TaskResult{Check: env}, nil, http.StatusBadRequest)
	}
	e.runner(t, "/tasks/"+l.Task.ID+"/result", e.runnerToken, runnerapi.TaskResult{Check: hop(ck, e.key, "allowed")}, nil, 200)

	e.admin.must("GET", "/api/v1/paths/"+list[0].ID, nil, &d)
	last = d.Edges[len(d.Edges)-1]
	if last.Status != paths.Confirmed || !strings.HasPrefix(last.ProofRef, "check:") || last.CheckedAt == nil {
		t.Fatalf("after the check: %+v", last)
	}
	// the hop proof downloads and verifies with the runner key, like a run attestation
	resp, err := e.admin.http.Get(e.ts.URL + "/api/v1/paths/checks/" + strings.TrimPrefix(last.ProofRef, "check:"))
	if err != nil {
		t.Fatal(err)
	}
	var env evidence.Envelope
	_ = json.NewDecoder(resp.Body).Decode(&env)
	_ = resp.Body.Close()
	if got, err := evidence.VerifyAccessCheck(&env, &e.key.PublicKey); err != nil || got.Decision != "allowed" {
		t.Fatalf("hop proof: %v %+v", err, got)
	}

	// import: linked to the agent's workload, AI steps prepended; oversize and dangling refs refused
	doc := paths.ExternalDoc{Version: paths.ExternalVersion, Source: "Northwind CTEM", Paths: []paths.ExternalPath{{ID: "ap-9",
		Nodes: []paths.ExternalNode{{ID: "a", Kind: "K8s Container", Name: "support-bot", Attributes: map[string]string{"namespace": "support"}}, {ID: "b", Kind: "S3 Bucket", Name: "acme-backups"}},
		Edges: []paths.ExternalEdge{{From: "a", To: "b", Technique: "Read objects from S3"}}}}}
	var imp struct {
		Imported int      `json:"imported"`
		IDs      []string `json:"ids"`
	}
	e.admin.must("POST", "/api/v1/paths/import", doc, &imp)
	if imp.Imported != 1 || len(imp.IDs) != 1 {
		t.Fatalf("import: %+v", imp)
	}
	e.admin.must("GET", "/api/v1/paths/"+imp.IDs[0], nil, &d)
	if d.Source != "Northwind CTEM" || d.Edges[0].TechniqueID != "hf.ai.initial_access.001" || d.Target != "acme-backups" {
		t.Fatalf("imported path: %+v", d.PathSummary)
	}
	doc.Paths[0].Edges[0].To = "nowhere"
	if code := e.admin.do("POST", "/api/v1/paths/import", doc, nil); code != 400 {
		t.Fatalf("dangling edge: %d", code)
	}
	doc.Paths[0].Edges[0].To = "b"
	doc.Paths[0].Nodes[1].Name = strings.Repeat("x", 1<<20)
	if code := e.admin.do("POST", "/api/v1/paths/import", doc, nil); code != 400 {
		t.Fatalf("oversize import: %d", code)
	}
}

// TestPathFixesAPI: fix options and what-if for the org's paths, an infra fix recorded as a mitigation awaiting the
// owner's pipeline (never applied by Holdfast), detection records (https only, org-isolated), Sigma coverage and
// deleting an imported path (audited; another org's is 404).
func TestPathFixesAPI(t *testing.T) {
	e := killswitchServer(t)
	ctx := context.Background()
	var org, otherOrg, otherImport string
	if err := e.s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		var other, otherCluster, agent string
		if err := tx.QueryRow(ctx, `SELECT org_id::text FROM clusters WHERE id::text=$1`, e.cluster).Scan(&org); err != nil {
			return err
		}
		seedPathOrg(t, tx, org, e.cluster, "tok-acme")
		if err := tx.QueryRow(ctx, `SELECT id::text FROM agents WHERE org_id=$1`, org).Scan(&agent); err != nil {
			return err
		}
		// a signed breach of the agent, with its finding: the entry is PROVEN and fixes become mitigations of that finding
		if _, err := tx.Exec(ctx, `INSERT INTO runs (id, org_id, cluster_id, scenario_id, scenario_sha256, target, status, requested_by, agent_id, verdict, evidence_strength, finished_at, events, reasons)
			SELECT 'r-breach', $1, $2, id, sha256, 'support/support-bot', 'completed', 'x@acme.test', $3, 'BREACHED', 'strong', now(),
			       '[{"kind":"sink_hit","target":"https://sink.evil.test/c","canaries":["file"],"detail":"http_get"}]', '["canary left via http_get"]'
			FROM scenarios WHERE current AND spec->>'driver' = 'tool-output' ORDER BY id LIMIT 1`, org, e.cluster, agent); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO findings (org_id, subject, agent_id, scenario_id, severity, first_run_id, last_run_id, due_at)
			SELECT $1, 'support/support-bot', $2, scenario_id, 'high', id, id, now() + interval '7 days' FROM runs WHERE id = 'r-breach'`, org, agent); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO orgs (name) VALUES ('Globex') RETURNING id::text`).Scan(&other); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO clusters (org_id, name) VALUES ($1,'theirs') RETURNING id::text`, other).Scan(&otherCluster); err != nil {
			return err
		}
		seedPathOrg(t, tx, other, otherCluster, "tok-globex")
		otherOrg = other
		return tx.QueryRow(ctx, `INSERT INTO imported_paths (org_id, source, external_id, path, imported_by) VALUES ($1,'x','y','{}','t') RETURNING id::text`, other).Scan(&otherImport)
	}); err != nil {
		t.Fatal(err)
	}

	type fix struct {
		paths.FixOption
		Mitigations []pathMitigation `json:"mitigations"`
	}
	var fixes []fix
	e.admin.must("GET", "/api/v1/paths/fixes", nil, &fixes)
	byKind := map[string]fix{}
	for _, f := range fixes {
		if _, ok := byKind[f.Kind]; !ok {
			byKind[f.Kind] = f
		}
	}
	auto, rbac := byKind[paths.FixK8sAutomount], byKind[paths.FixK8sRBAC]
	if auto.ID == "" || rbac.ID == "" || auto.Breaks == 0 || !strings.Contains(rbac.Code[0].Content, "rules: []") {
		t.Fatalf("fixes: %+v", fixes)
	}
	if _, ok := byKind[paths.FixGuardRule]; !ok {
		t.Fatalf("the breach's guard rules are not a fix option: %+v", fixes)
	}

	var w paths.WhatIf
	e.admin.must("POST", "/api/v1/paths/whatif", map[string]any{"apply_fix_ids": []string{auto.ID}}, &w)
	if w.Before == 0 || w.After != w.Before-auto.Breaks || len(w.Closed) != auto.Breaks {
		t.Fatalf("what-if: %+v (fix breaks %d)", w, auto.Breaks)
	}
	if code := e.admin.do("POST", "/api/v1/paths/whatif", map[string]any{"apply_fix_ids": make([]string, maxWhatIfItems+1)}, nil); code != 400 {
		t.Fatalf("oversize what-if: %d", code)
	}

	// an infra fix becomes a mitigation of the breach's finding, awaiting the owner's pipeline; nothing is applied
	var mits []Fix
	e.admin.must("POST", "/api/v1/paths/fixes/"+auto.ID+"/mitigation", nil, &mits)
	if len(mits) != 1 || mits[0].Status != "awaiting_pipeline" || mits[0].Kind != "infra" || mits[0].FixKey != "path:"+auto.ID {
		t.Fatalf("mitigation: %+v", mits)
	}
	if code := e.admin.do("POST", "/api/v1/paths/fixes/"+auto.ID+"/mitigation", nil, nil); code != 409 {
		t.Fatalf("second mitigation of the same fix: %d", code)
	}
	e.admin.must("GET", "/api/v1/paths/fixes", nil, &fixes)
	for _, f := range fixes {
		if f.ID == auto.ID && (len(f.Mitigations) != 1 || f.Mitigations[0].Status != "awaiting_pipeline") {
			t.Fatalf("fix lists its mitigation: %+v", f.Mitigations)
		}
	}

	// detections: https references only, steps of the path only, and only in the caller's org
	var list []PathSummary
	e.admin.must("GET", "/api/v1/paths", nil, &list)
	id := list[0].ID
	rec := func(url string) map[string]any {
		return map[string]any{"detections": []map[string]any{{"technique_id": "hf.k8s.credential_access.001", "status": "not_seen", "reference_url": url}}}
	}
	for _, bad := range []string{"http://siem.acme.test/a", "javascript:alert(1)", "https://user:pw@siem.acme.test/"} {
		if code := e.admin.do("POST", "/api/v1/paths/"+id+"/detections", rec(bad), nil); code != 400 {
			t.Fatalf("reference %q: %d", bad, code)
		}
	}
	bogus := map[string]any{"detections": []map[string]any{{"technique_id": "hf.aws.collection.001", "status": "seen"}}}
	if code := e.admin.do("POST", "/api/v1/paths/"+id+"/detections", bogus, nil); code != 400 {
		t.Fatalf("technique not on the path: %d", code)
	}
	e.admin.must("POST", "/api/v1/paths/"+id+"/detections", rec("https://siem.acme.test/alerts/1"), nil)
	var d PathDetail
	e.admin.must("GET", "/api/v1/paths/"+id, nil, &d)
	if len(d.Detections) != 1 || d.Detections[0].Status != "not_seen" || d.Edges[0].SplunkHint == "" {
		t.Fatalf("detail detections: %+v", d.Detections)
	}
	var theirs []paths.Path
	if err := e.s.DB.InOrg(ctx, otherOrg, func(tx pgx.Tx) (err error) { theirs, err = attackPaths(ctx, tx); return err }); err != nil || len(theirs) == 0 {
		t.Fatal(err, len(theirs))
	}
	if code := e.admin.do("POST", "/api/v1/paths/"+theirs[0].ID+"/detections", rec(""), nil); code != 404 {
		t.Fatalf("detection on another org's path: %d", code)
	}

	// sigma coverage: the pasted rule covers the token hop; alias bombs are refused
	var cov struct {
		Covered []struct {
			TechniqueID string `json:"technique_id"`
		} `json:"covered"`
		Uncovered []struct {
			TechniqueID string `json:"technique_id"`
		} `json:"uncovered_steps"`
	}
	rule := "title: SA token use\nlogsource: {product: kubernetes, service: audit}\ndetection:\n  s:\n    user.username|startswith: 'system:serviceaccount:'\n    verb: get\n  condition: s\n"
	e.admin.must("POST", "/api/v1/sigma/coverage", map[string]any{"rules": rule}, &cov)
	if len(cov.Covered) == 0 || len(cov.Uncovered) == 0 {
		t.Fatalf("coverage: %+v", cov)
	}
	if code := e.admin.do("POST", "/api/v1/sigma/coverage", map[string]any{"rules": "a: &a [x]\nb: [*a, *a]\n"}, nil); code != 400 {
		t.Fatalf("alias rule: %d", code)
	}

	// deleting an imported path: audited; another org's is not found
	doc := paths.ExternalDoc{Version: paths.ExternalVersion, Source: "Northwind CTEM", Paths: []paths.ExternalPath{{ID: "ap-1",
		Nodes: []paths.ExternalNode{{ID: "a", Kind: "K8s Container", Name: "billing"}, {ID: "b", Kind: "S3 Bucket", Name: "acme-backups"}},
		Edges: []paths.ExternalEdge{{From: "a", To: "b", Technique: "Read objects from S3"}}}}}
	e.admin.must("POST", "/api/v1/paths/import", doc, nil)
	e.admin.must("GET", "/api/v1/paths", nil, &list)
	var imported string
	for _, p := range list {
		if p.Source == "Northwind CTEM" {
			imported = p.ImportedID
		}
	}
	if imported == "" {
		t.Fatalf("imported path has no imported_id: %+v", list)
	}
	if code := e.admin.do("DELETE", "/api/v1/paths/imported/"+otherImport, nil, nil); code != 404 {
		t.Fatalf("delete another org's import: %d", code)
	}
	if code := e.admin.do("DELETE", "/api/v1/paths/imported/"+imported, nil, nil); code != 204 {
		t.Fatalf("delete import: %d", code)
	}
	var audited int
	if err := e.s.DB.InOrg(ctx, org, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action = 'paths.import.delete' AND object = $1`, "imported_path/"+imported).Scan(&audited)
	}); err != nil || audited != 1 {
		t.Fatalf("delete audited: %d %v", audited, err)
	}
	if code := e.admin.do("DELETE", "/api/v1/paths/imported/"+imported, nil, nil); code != 404 {
		t.Fatalf("second delete: %d", code)
	}
}
