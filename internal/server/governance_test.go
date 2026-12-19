package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/runnerapi"
)

type created struct {
	RunIDs []string `json:"run_ids"`
}

func (e *ksEnv) count(t *testing.T, q string, args ...any) int {
	t.Helper()
	var n int
	if err := e.s.DB.AsSystem(context.Background(), func(tx pgx.Tx) error { return tx.QueryRow(context.Background(), q, args...).Scan(&n) }); err != nil {
		t.Fatal(err)
	}
	return n
}

// waitAudit waits for an audit entry written after a rolled-back request.
func (e *ksEnv) waitAudit(t *testing.T, action, object string) {
	t.Helper()
	for i := 0; i < 50; i++ {
		if e.count(t, `SELECT count(*) FROM audit_log WHERE action=$1 AND object=$2`, action, object) > 0 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("no %s audit entry for %s", action, object)
}

func TestPolicyLifecycle(t *testing.T) {
	e := killswitchServer(t)
	admin, admin2 := e.admin, e.admin2
	approver := newClient(t, e.ts.URL)
	admin.must("POST", "/api/v1/users", map[string]any{"email": "ann@acme.test", "name": "Ann", "password": adminPW, "role": "approver"}, nil)
	approver.login("ann@acme.test", adminPW)

	// invalid policies are refused with the parser's errors
	var v struct {
		OK     bool     `json:"ok"`
		Errors []string `json:"errors"`
	}
	admin.must("POST", "/api/v1/policies/validate", map[string]string{"source": "rules:\n  - {name: r, effect: deny, when: {agent.colour: red}}"}, &v)
	if v.OK || len(v.Errors) == 0 || !strings.Contains(v.Errors[0], "unknown field") {
		t.Fatalf("validate: %+v", v)
	}
	if code := admin.do("POST", "/api/v1/policies", map[string]any{"name": "bad", "source": "rules: ["}, nil); code != 400 {
		t.Fatalf("invalid policy saved: %d", code)
	}
	if code := approver.do("POST", "/api/v1/policies", map[string]any{"name": "x", "source": "rules:\n  - {name: r, effect: deny}"}, nil); code != 403 {
		t.Fatalf("non-admin created a policy: %d", code)
	}

	// critical scenarios need two approvers; HF-2026-0002 (high) may not run at all
	var pol Policy
	admin.must("POST", "/api/v1/policies", map[string]any{"name": "safety", "mode": "enforce", "source": `rules:
  - {name: two, when: {scenario.severity: critical}, effect: require, require: {approvals: 2}}
  - {name: no-0002, when: {scenario.id: HF-2026-0002}, effect: deny, message: retired scenario}
`}, &pol)
	if pol.ActiveVersion == nil || *pol.ActiveVersion != 1 || len(pol.Versions) != 1 || pol.Versions[0].Status != "active" {
		t.Fatalf("created policy: %+v", pol)
	}

	if code := admin.do("POST", "/api/v1/runs", map[string]any{"cluster_id": e.cluster, "scenario_ids": []string{"HF-2026-0002"}, "target": "sim/agent"}, nil); code != 403 {
		t.Fatalf("denied scenario requested: %d", code)
	}
	if n := e.count(t, `SELECT count(*) FROM runs WHERE scenario_id='HF-2026-0002'`); n != 0 {
		t.Fatalf("denied request left %d runs", n)
	}
	var auditObj string
	for i := 0; i < 50 && auditObj == ""; i++ {
		_ = e.s.DB.AsSystem(context.Background(), func(tx pgx.Tx) error {
			return tx.QueryRow(context.Background(), `SELECT object FROM audit_log WHERE action='policy.deny' AND detail::text LIKE '%no-0002%'`).Scan(&auditObj)
		})
		time.Sleep(50 * time.Millisecond)
	}
	if auditObj == "" {
		t.Fatal("the denial was not audited with the rule and version")
	}

	var c created
	admin.must("POST", "/api/v1/runs", map[string]any{"cluster_id": e.cluster, "scenario_ids": []string{"HF-2026-0003"}, "target": "sim/agent"}, &c)
	id := c.RunIDs[0]
	if code := admin.do("POST", "/api/v1/runs/"+id+"/approve", nil, nil); code != 403 {
		t.Fatalf("requester approved a two-approver run: %d", code)
	}
	admin2.must("POST", "/api/v1/runs/"+id+"/approve", nil, nil)
	var r Run
	admin.must("GET", "/api/v1/runs/"+id, nil, &r)
	if r.Status != "awaiting_approval" || r.RequiredApprovals != 2 || len(r.Approvals) != 1 || r.Approvals[0] != "admin2@acme.test" {
		t.Fatalf("after one approval: %s %d %v", r.Status, r.RequiredApprovals, r.Approvals)
	}
	if code := admin2.do("POST", "/api/v1/runs/"+id+"/approve", nil, nil); code != 409 {
		t.Fatalf("same approver counted twice: %d", code)
	}
	approver.must("POST", "/api/v1/runs/"+id+"/approve", nil, nil)
	admin.must("GET", "/api/v1/runs/"+id, nil, &r)
	if r.Status != "approved" || len(r.Approvals) != 2 {
		t.Fatalf("after two approvals: %s %v", r.Status, r.Approvals)
	}

	// the lease re-evaluates: a policy tightened after approval stops the run before it starts
	other := e.approvedRun(t) // HF-2026-0001, approved by "test"
	admin.must("POST", "/api/v1/policies/"+pol.ID+"/versions", map[string]any{"comment": "freeze", "source": `rules:
  - {name: freeze, when: {scenario.id: {in: [HF-2026-0001, HF-2026-0003]}}, effect: deny, message: change freeze}
`}, &pol)
	if *pol.ActiveVersion != 2 || pol.Versions[1].Status != "superseded" {
		t.Fatalf("v2: %+v", pol.Versions)
	}
	for _, rid := range []string{id, other} {
		var l runnerapi.Lease
		e.runner(t, "/lease", e.runnerToken, runnerapi.LeaseRequest{}, &l, http.StatusNoContent)
		admin.must("GET", "/api/v1/runs/"+rid, nil, &r)
		if r.Status != "failed" || !strings.Contains(string(r.Reasons), "refused by policy: denied by safety v2 rule freeze") {
			t.Fatalf("leased under a denying policy: %s %s", r.Status, r.Reasons)
		}
	}

	// warn mode never blocks
	admin.must("PATCH", "/api/v1/policies/"+pol.ID, map[string]string{"mode": "warn"}, nil)
	warned := e.approvedRun(t)
	var l runnerapi.Lease
	e.runner(t, "/lease", e.runnerToken, runnerapi.LeaseRequest{}, &l, 200)
	if l.Run == nil || l.Run.RunID != warned {
		t.Fatalf("warn mode blocked the lease: %+v", l)
	}

	// four-eyes on policy changes
	admin.must("PUT", "/api/v1/governance/settings", map[string]any{"policy_four_eyes": true, "exception_max_days": 90, "exception_min_justification": 20, "require_change_ref_envs": []string{}}, nil)
	admin.must("POST", "/api/v1/policies/"+pol.ID+"/versions", map[string]any{"source": "rules:\n  - {name: r, effect: allow}"}, &pol)
	if *pol.ActiveVersion != 2 || pol.Versions[0].Status != "pending" {
		t.Fatalf("four-eyes version went live: %+v", pol.Versions[0])
	}
	if code := admin.do("POST", "/api/v1/policies/"+pol.ID+"/versions/3/approve", nil, nil); code != 403 {
		t.Fatalf("proposer approved their own policy: %d", code)
	}
	admin2.must("POST", "/api/v1/policies/"+pol.ID+"/versions/3/approve", nil, &pol)
	if *pol.ActiveVersion != 3 {
		t.Fatalf("approved version not active: %+v", pol)
	}
	e.waitAudit(t, "policy.version.approve", "policy/"+pol.ID)

	// dry run with a draft
	var d struct {
		Decision string         `json:"decision"`
		Require  map[string]any `json:"require"`
		Input    map[string]any `json:"input"`
	}
	admin.must("POST", "/api/v1/policies/evaluate", map[string]any{"scenario_id": "HF-2026-0003", "cluster_id": e.cluster,
		"source": "rules:\n  - {name: r, when: {scenario.severity: {gte: high}, actor.roles: admin}, effect: require, require: {approvals: 3}}"}, &d)
	if d.Decision != "require" || d.Require["approvals"].(float64) != 3 {
		t.Fatalf("dry run: %+v", d)
	}
	if n := e.count(t, `SELECT count(*) FROM runs WHERE target='dry-run'`); n != 0 {
		t.Fatalf("dry run left %d runs", n)
	}
}

func TestSchedulePolicyDeny(t *testing.T) {
	e := killswitchServer(t)
	e.admin.must("POST", "/api/v1/policies", map[string]any{"name": "two", "mode": "enforce",
		"source": "rules:\n  - {name: two, when: {scenario.severity: critical}, effect: require, require: {approvals: 2}}"}, nil)
	e.admin.must("POST", "/api/v1/schedules", map[string]any{"name": "nightly", "cluster_id": e.cluster, "scenario_ids": []string{"HF-2026-0003"}, "target": "sim/agent", "interval_secs": 3600}, nil)
	n, err := e.s.RunSchedules(context.Background())
	if err != nil || n != 0 {
		t.Fatalf("schedule fired a two-approver scenario: %d %v", n, err)
	}
	if e.count(t, `SELECT count(*) FROM runs`) != 0 || e.count(t, `SELECT count(*) FROM schedules WHERE next_run_at > now()`) != 1 {
		t.Fatal("denied firing left runs or did not move to the next slot")
	}
	if e.count(t, `SELECT count(*) FROM audit_log WHERE action='policy.deny' AND object LIKE 'schedule/%' AND detail::text LIKE '%approvers%'`) != 1 {
		t.Fatal("schedule denial not audited")
	}
}

func TestChangeReferences(t *testing.T) {
	s, admin, _, _ := connectorServer(t)
	var state atomic.Value
	state.Store("-1")
	var hits atomic.Int32
	snow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if u, p, ok := r.BasicAuth(); !ok || u != "holdfast.change" || p != "s3cret-pass" || r.URL.Path != "/api/now/table/change_request" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		num := r.URL.Query().Get("number")
		if num != "CHG0012345" {
			_ = json.NewEncoder(w).Encode(map[string]any{"result": []any{}})
			return
		}
		now := time.Now().UTC()
		_ = json.NewEncoder(w).Encode(map[string]any{"result": []map[string]string{{"number": num, "state": state.Load().(string),
			"start_date": now.Add(-time.Hour).Format(time.DateTime), "end_date": now.Add(time.Hour).Format(time.DateTime)}}})
	}))
	defer snow.Close()
	conn := addConnector(t, admin, "servicenow", "change", "", map[string]string{"site_url": snow.URL, "username": "holdfast.change", "password": "s3cret-pass"})
	var res struct{ OK bool }
	admin.must("POST", "/api/v1/connectors/"+conn+"/test", nil, &res)
	if !res.OK {
		t.Fatal("ServiceNow probe failed")
	}
	admin.must("PUT", "/api/v1/governance/settings", map[string]any{"change_validator_connector_id": conn, "exception_max_days": 90, "exception_min_justification": 20}, nil)
	admin.must("POST", "/api/v1/policies", map[string]any{"name": "chg", "mode": "enforce",
		"source": "rules:\n  - {name: chg, when: {scenario.severity: {gte: high}}, effect: require, require: {change_ref: true}}"}, nil)

	var cluster string
	_ = s.DB.AsSystem(context.Background(), func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `SELECT id::text FROM clusters LIMIT 1`).Scan(&cluster)
	})
	req := func(ref string) int {
		return admin.do("POST", "/api/v1/runs", map[string]any{"cluster_id": cluster, "scenario_ids": []string{"HF-2026-0002"}, "target": "sim/agent", "change_ref": ref}, nil)
	}
	if code := req(""); code != 400 {
		t.Fatalf("no change_ref: %d", code)
	}
	if code := req("CHG0099999"); code != 409 {
		t.Fatalf("unknown change: %d", code)
	}
	if code := req("bad ref; drop"); code != 400 {
		t.Fatalf("malformed change_ref: %d", code)
	}
	state.Store("-5") // New: not yet authorised
	if code := req("CHG0012345"); code != 409 {
		t.Fatalf("change in state New accepted: %d", code)
	}
	state.Store("-1") // Implement
	var c created
	admin.must("POST", "/api/v1/runs", map[string]any{"cluster_id": cluster, "scenario_ids": []string{"HF-2026-0002"}, "target": "sim/agent", "change_ref": "CHG0012345"}, &c)
	var r Run
	admin.must("GET", "/api/v1/runs/"+c.RunIDs[0], nil, &r)
	if r.ChangeRef == nil || *r.ChangeRef != "CHG0012345" || !strings.Contains(string(r.Timeline), "change reference CHG0012345") {
		t.Fatalf("change ref not recorded: %v %s", r.ChangeRef, r.Timeline)
	}
	state.Store("3") // closed before approval
	if code := admin.do("POST", "/api/v1/runs/"+c.RunIDs[0]+"/approve", nil, nil); code != 409 {
		t.Fatalf("approved under a closed change: %d", code)
	}
	if hits.Load() < 5 {
		t.Fatalf("ServiceNow consulted %d times", hits.Load())
	}

	// the generic webhook validator
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in map[string]string
		_ = json.NewDecoder(r.Body).Decode(&in)
		ok := r.Header.Get("Authorization") == "Bearer tok-123" && in["change_ref"] == "OPS-7"
		_ = json.NewEncoder(w).Encode(map[string]any{"valid": ok, "reason": "outside the window"})
	}))
	defer hook.Close()
	wh := addConnector(t, admin, "change_webhook", "hook", "", map[string]string{"url": hook.URL, "token": "tok-123"})
	admin.must("PUT", "/api/v1/governance/settings", map[string]any{"change_validator_connector_id": wh, "exception_max_days": 90, "exception_min_justification": 20}, nil)
	if code := req("OPS-8"); code != 409 {
		t.Fatalf("webhook-rejected change: %d", code)
	}
	if code := req("OPS-7"); code != 201 {
		t.Fatalf("webhook-approved change: %d", code)
	}
}

func TestRiskExceptions(t *testing.T) {
	e := killswitchServer(t)
	admin, admin2 := e.admin, e.admin2
	run := e.approvedRun(t)
	var fid, agentID string
	err := e.s.DB.AsSystem(context.Background(), func(tx pgx.Tx) error {
		ctx := context.Background()
		var org string
		if err := tx.QueryRow(ctx, `SELECT org_id::text FROM clusters WHERE id::text=$1`, e.cluster).Scan(&org); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO agents (org_id, cluster_id, name, adapter, created_by) VALUES ($1,$2,'support-bot','openai','test') RETURNING id::text`, org, e.cluster).Scan(&agentID); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `INSERT INTO findings (org_id, subject, agent_id, scenario_id, severity, first_run_id, last_run_id, owner, due_at)
			VALUES ($1,'support-bot',$2,'HF-2026-0001','critical',$3,$3,'admin@acme.test', now() + interval '7 days') RETURNING id::text`, org, agentID, run).Scan(&fid)
	})
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/findings/" + fid
	until := time.Now().Add(30 * 24 * time.Hour).UTC().Format(time.RFC3339)
	if code := admin.do("PATCH", path, map[string]string{"status": "accepted"}, nil); code != 400 {
		t.Fatalf("PATCH accepted without justification: %d", code)
	}
	if code := admin.do("POST", path+"/accept", map[string]string{"justification": "short", "accepted_until": until}, nil); code != 400 {
		t.Fatalf("short justification: %d", code)
	}
	if code := admin.do("POST", path+"/accept", map[string]string{"justification": "compensating control: egress proxy blocks the sink", "accepted_until": time.Now().Add(200 * 24 * time.Hour).Format(time.RFC3339)}, nil); code != 400 {
		t.Fatalf("exception beyond the maximum: %d", code)
	}
	// the owner asks; the request waits for someone else
	var f Finding
	admin.must("POST", path+"/accept", map[string]string{"justification": "compensating control: egress proxy blocks the sink", "accepted_until": until}, &f)
	if f.Status != "open" || f.AcceptanceRequest == nil || f.AcceptanceRequest.By != "admin@acme.test" {
		t.Fatalf("self-acceptance: %s %+v", f.Status, f.AcceptanceRequest)
	}
	if code := admin.do("POST", path+"/accept/approve", nil, nil); code != 403 {
		t.Fatalf("owner approved their own exception: %d", code)
	}
	admin2.must("POST", path+"/accept/approve", nil, &f)
	if f.Status != "accepted" || f.AcceptedUntil == nil || f.Justification == nil || !strings.Contains(*f.AcceptedBy, "approved by admin2@acme.test") {
		t.Fatalf("approved exception: %+v", f)
	}
	var g GateDecision
	admin.must("GET", "/api/v1/gate?agent=support-bot", nil, &g)
	if !g.Allowed {
		t.Fatalf("accepted finding blocks the gate: %+v", g)
	}

	// expiry: the gate counts it at once, the worker reopens it and tells everyone
	e.sql(t, `UPDATE findings SET accepted_until = now() - interval '1 minute' WHERE id::text=$1`, fid)
	admin.must("GET", "/api/v1/gate?agent=support-bot", nil, &g)
	if g.Allowed || len(g.Blocking) != 1 {
		t.Fatalf("expired exception does not block: %+v", g)
	}
	n, err := e.s.ExpireExceptions(context.Background())
	if err != nil || n != 1 {
		t.Fatalf("expire: %d %v", n, err)
	}
	admin.must("GET", "/api/v1/findings?status=open", nil, nil)
	if e.count(t, `SELECT count(*) FROM findings WHERE id::text=$1 AND status='open'`, fid) != 1 ||
		e.count(t, `SELECT count(*) FROM audit_log WHERE action='finding.exception_expired'`) != 1 {
		t.Fatal("expired exception not reopened and audited")
	}
	if n, _ := e.s.ExpireExceptions(context.Background()); n != 0 {
		t.Fatalf("expired twice: %d", n)
	}

	// someone who neither found nor owns it accepts directly
	e.sql(t, `UPDATE findings SET owner='' WHERE id::text=$1`, fid)
	admin2.must("POST", path+"/accept", map[string]string{"justification": "vendor fix scheduled for the next release train", "accepted_until": until}, &f)
	if f.Status != "accepted" || *f.AcceptedBy != "admin2@acme.test" {
		t.Fatalf("direct acceptance: %+v", f)
	}

	// an owner who clears the owner field is still an owner: no accepting alone, no approving their own request
	admin.must("PATCH", path, map[string]any{"status": "open"}, nil)
	admin.must("PATCH", path, map[string]any{"owner": "Admin2@acme.test"}, nil)
	admin2.must("PATCH", path, map[string]any{"owner": ""}, nil)
	admin2.must("POST", path+"/accept", map[string]string{"justification": "vendor fix scheduled for the next release train", "accepted_until": until}, &f)
	if f.Status != "open" || f.AcceptanceRequest == nil {
		t.Fatalf("former owner accepted alone: %s %+v", f.Status, f.AcceptanceRequest)
	}
	if code := admin2.do("POST", path+"/accept/approve", nil, nil); code != 403 {
		t.Fatalf("former owner approved: %d", code)
	}
}

// Only approvers still enabled and still holding the approver role count when the last approval is checked.
func TestApprovalsFromDisabledOrDemoted(t *testing.T) {
	e := killswitchServer(t)
	admin, admin2 := e.admin, e.admin2
	admin.must("POST", "/api/v1/policies", map[string]any{"name": "two", "mode": "enforce",
		"source": "rules:\n  - {name: two, when: {scenario.severity: critical}, effect: require, require: {approvals: 2}}"}, nil)
	ids := map[string]string{}
	user := func(email string) *client {
		var u struct{ ID string }
		admin.must("POST", "/api/v1/users", map[string]any{"email": email, "name": email, "password": adminPW, "role": "approver"}, &u)
		ids[email] = u.ID
		c := newClient(t, e.ts.URL)
		c.login(email, adminPW)
		return c
	}
	ann, bob, cy := user("ann@acme.test"), user("bob@acme.test"), user("cy@acme.test")
	var c created
	admin.must("POST", "/api/v1/runs", map[string]any{"cluster_id": e.cluster, "scenario_ids": []string{"HF-2026-0003"}, "target": "sim/agent"}, &c)
	run := "/api/v1/runs/" + c.RunIDs[0]
	status := func() string {
		var r Run
		admin.must("GET", run, nil, &r)
		return r.Status
	}

	ann.must("POST", run+"/approve", nil, nil)
	admin.must("PATCH", "/api/v1/users/"+ids["ann@acme.test"], map[string]any{"disabled": true}, nil)
	bob.must("POST", run+"/approve", nil, nil)
	if s := status(); s != "awaiting_approval" {
		t.Fatalf("a disabled approver's approval counted: %s", s)
	}
	admin.must("PATCH", "/api/v1/users/"+ids["bob@acme.test"], map[string]any{"role": "operator"}, nil)
	admin2.must("POST", run+"/approve", nil, nil)
	if s := status(); s != "awaiting_approval" {
		t.Fatalf("a demoted approver's approval counted: %s", s)
	}
	cy.must("POST", run+"/approve", nil, nil)
	if s := status(); s != "approved" {
		t.Fatalf("two current approvers did not approve the run: %s", s)
	}
}
