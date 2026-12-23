package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/runnerapi"
)

func TestIAMRoleName(t *testing.T) {
	for in, want := range map[string]string{"agent-role": "agent-role", "arn:aws:iam::111122223333:role/agent-role": "agent-role",
		"arn:aws:iam::111122223333:role/agents/prod/agent-role": "agent-role", "arn:aws-us-gov:iam::111122223333:role/r": "r"} {
		if got, ok := iamRoleName(in); !ok || got != want {
			t.Errorf("%s: %q %v", in, got, ok)
		}
	}
	for _, bad := range []string{"", "a b", "arn:aws:iam::1:role/x", "arn:aws:iam::111122223333:user/x", "arn:aws:sts::111122223333:assumed-role/x/s", "r/../x"} {
		if _, ok := iamRoleName(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
	p := map[string]string{"role": "arn:aws:iam::111122223333:role/agents/agent-role"}
	if err := validContainment("aws-lambda", "revoke_sessions", p); err != nil || p["role"] != "agent-role" {
		t.Fatalf("revoke_sessions: %v %v", err, p)
	}
	for _, c := range []struct {
		kind, action string
		params       map[string]string
	}{{"k8s-deployment", "revoke_sessions", map[string]string{"role": "r"}}, {"aws-lambda", "rotate_sa_token", nil},
		{"k8s-deployment", "rotate_sa_token", map[string]string{"x": "y"}}, {"aws-lambda", "revoke_sessions", map[string]string{"role": "r", "x": "y"}}} {
		if err := validContainment(c.kind, c.action, c.params); err == nil {
			t.Errorf("%s on %s with %v accepted", c.action, c.kind, c.params)
		}
	}
}

func TestRevocationSkipped(t *testing.T) {
	for _, c := range []struct {
		via   string
		in    haltIn
		allow bool
	}{
		{"console", haltIn{ScopeKind: "org", byAdmin: true}, true},
		{"console", haltIn{ScopeKind: "agent"}, false}, // not an admin session
		{"tripwire", haltIn{ScopeKind: "agent"}, true},
		{"canary", haltIn{ScopeKind: "agent"}, true},
		{"tripwire", haltIn{ScopeKind: "org"}, false},
		{"api", haltIn{ScopeKind: "agent", byAdmin: true}, false},
		{"breakglass", haltIn{ScopeKind: "agent"}, false},
		{"slack", haltIn{ScopeKind: "agent"}, false},
		{"pagerduty", haltIn{ScopeKind: "agent"}, false},
	} {
		if got := revocationSkipped(c.via, &c.in); (got == "") != c.allow {
			t.Errorf("%s %+v: %q", c.via, c.in, got)
		}
	}
}

func TestValidProof(t *testing.T) {
	e := killswitchServer(t)
	pub := evidencePEM(e)
	now := time.Now()
	good := proofFor(e, runnerapi.LeaseProof("c1", now), now)
	if !validProof(good, pub, "c1", "", now) {
		t.Fatal("valid lease proof refused")
	}
	for name, h := range map[string]string{
		"other cluster":            proofFor(e, runnerapi.LeaseProof("c2", now), now),
		"result proof for a lease": proofFor(e, runnerapi.ResultProof("c1", "t1", now), now),
		"stale":                    proofFor(e, runnerapi.LeaseProof("c1", now.Add(-2*time.Minute)), now.Add(-2*time.Minute)),
		"empty":                    "", "garbage": "x.y",
	} {
		if validProof(h, pub, "c1", "", now) {
			t.Errorf("%s accepted", name)
		}
	}
	if !validProof(proofFor(e, runnerapi.ResultProof("c1", "t1", now), now), pub, "c1", "t1", now) ||
		validProof(proofFor(e, runnerapi.ResultProof("c1", "t2", now), now), pub, "c1", "t1", now) {
		t.Fatal("result proof is not bound to its task")
	}
}

func evidencePEM(e *ksEnv) string {
	var pub string
	_ = e.s.DB.AsSystem(context.Background(), func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `SELECT public_key FROM clusters WHERE id::text=$1`, e.cluster).Scan(&pub)
	})
	return pub
}

// proofFor is what the runner sends in runnerapi.ProofHeader.
func proofFor(e *ksEnv, msg string, at time.Time) string {
	d := sha256.Sum256([]byte(msg))
	sig, _ := ecdsa.SignASN1(rand.Reader, e.key, d[:])
	return fmt.Sprintf("%d.%s", at.Unix(), base64.StdEncoding.EncodeToString(sig))
}

// graceCall is e.runner with a proof header.
func (e *ksEnv) graceCall(t *testing.T, path, proof string, in, out any, want int) {
	t.Helper()
	b, _ := json.Marshal(in)
	req, _ := http.NewRequest("POST", e.ts.URL+"/runner/v1"+path, strings.NewReader(string(b)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+e.runnerToken)
	if proof != "" {
		req.Header.Set(runnerapi.ProofHeader, proof)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != want {
		t.Fatalf("grace %s: %d %s, want %d", path, resp.StatusCode, body, want)
	}
	if out != nil && len(body) > 0 {
		_ = json.Unmarshal(body, out)
	}
}

// Credential revocation on the kill switch: off by default; with revoke_on_halt a drill dry-runs it and an admin's
// level 2 halt queues it for the agent's AWS role and ServiceAccount (same cluster only), run by the runner whose
// token the halt revoked (revocation tasks only, with proof of its key), each reported with its real status.
func TestHaltRevokesCredentials(t *testing.T) {
	e := killswitchServer(t)
	ctx := context.Background()
	var agent, org string
	err := e.s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		var k8s, aws, other, otherK8s string
		if err := tx.QueryRow(ctx, `SELECT org_id::text FROM clusters WHERE id::text=$1`, e.cluster).Scan(&org); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO clusters (org_id, name) VALUES ($1,'other') RETURNING id::text`, org).Scan(&other); err != nil {
			return err
		}
		for _, p := range []struct {
			provider, cluster string
			id                *string
		}{{"kubernetes", e.cluster, &k8s}, {"aws", e.cluster, &aws}, {"kubernetes", other, &otherK8s}} {
			if err := tx.QueryRow(ctx, `INSERT INTO integrations (org_id, cluster_id, provider, name, created_by) VALUES ($1,$2::uuid,$3,$3||$2::text,'test') RETURNING id::text`,
				org, p.cluster, p.provider).Scan(p.id); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO targets (org_id, cluster_id, integration_id, provider, kind, name, ref, attributes) VALUES
			($1,$2,$3,'kubernetes','k8s-deployment','prod/support-bot','deployment/prod/support-bot','{"namespace":"prod","workload":"support-bot","kind":"deployment"}'),
			($1,$2,$4,'aws','aws-lambda','support-bot','arn:aws:lambda:us-east-1:111122223333:function:support-bot','{"role":"arn:aws:iam::111122223333:role/agents/support-bot-role"}'),
			($1,$2,$4,'aws','aws-lambda','unrelated','arn:aws:lambda:us-east-1:111122223333:function:unrelated','{"role":"arn:aws:iam::111122223333:role/unrelated"}'),
			-- the same workload name in another namespace (staging) or on another cluster is another agent: never revoked
			($1,$2,$3,'kubernetes','k8s-deployment','staging/support-bot','deployment/staging/support-bot','{"namespace":"staging","workload":"support-bot","kind":"deployment"}'),
			($1,$5,$6,'kubernetes','k8s-deployment','prod/support-bot','deployment/prod/support-bot','{"namespace":"prod","workload":"support-bot","kind":"deployment"}')`,
			org, e.cluster, k8s, aws, other, otherK8s); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `INSERT INTO agents (org_id, cluster_id, name, adapter, created_by, config) VALUES ($1,$2,'support-bot','http','test',
			'{"sandbox.workload":"deployment/support-bot","sandbox.namespace":"prod"}') RETURNING id::text`, org, e.cluster).Scan(&agent)
	})
	if err != nil {
		t.Fatal(err)
	}
	var set killswitchSettings
	e.admin.must("GET", "/api/v1/killswitch/settings", nil, &set)
	if set.RevokeOnHalt {
		t.Fatal("revoke_on_halt is on by default")
	}
	e.admin.must("PUT", "/api/v1/killswitch/settings", map[string]any{"auto_halt_on": []string{}, "auto_halt_level": 1, "revoke_on_halt": true}, &set)

	type rev struct {
		ContainmentID string  `json:"containment_id"`
		TargetName    string  `json:"target_name"`
		Action        string  `json:"action"`
		DryRun        bool    `json:"dry_run"`
		Status        string  `json:"status"`
		Error         *string `json:"error"`
		Signature     *string `json:"signature"`
		Warning       *string `json:"warning"`
	}
	halt := func(id string) Halt {
		var hs []Halt
		e.admin.must("GET", "/api/v1/halts", nil, &hs)
		for _, h := range hs {
			if h.ID == id {
				return h
			}
		}
		t.Fatalf("halt %s not listed", id)
		return Halt{}
	}
	revs := func(id string) map[string]rev { // by action, and by target|action
		out := map[string]rev{}
		var rs []rev
		if err := json.Unmarshal(halt(id).Revocations, &rs); err != nil {
			t.Fatal(err)
		}
		for _, r := range rs {
			out[r.Action], out[r.TargetName+"|"+r.Action] = r, r
		}
		return out
	}
	signed := func(task *runnerapi.Task, dry bool, prev map[string]any) runnerapi.TaskResult {
		b, _ := json.Marshal(map[string]any{"containment_id": task.Contain.ID, "kind": "contain", "dry_run": dry, "previous": prev})
		d := sha256.Sum256(b)
		sig, _ := ecdsa.SignASN1(rand.Reader, e.key, d[:])
		return runnerapi.TaskResult{Contain: &runnerapi.ContainResult{Previous: prev, Payload: string(b), Signature: base64.StdEncoding.EncodeToString(sig)}}
	}
	lease := func(proof string) *runnerapi.Task {
		var l runnerapi.Lease
		e.graceCall(t, "/lease", proof, runnerapi.LeaseRequest{}, &l, 200)
		if l.Task == nil || l.Task.Contain == nil {
			t.Fatalf("lease: %+v", l)
		}
		return l.Task
	}
	leaseProof := func() string { return proofFor(e, runnerapi.LeaseProof(e.cluster, time.Now()), time.Now()) }
	resultProof := func(task string) string {
		return proofFor(e, runnerapi.ResultProof(e.cluster, task, time.Now()), time.Now())
	}

	// a drill dry-runs both revocations; a ServiceAccount linked to an unknown AWS role (IRSA) carries a warning
	var drill Halt
	e.admin.must("POST", "/api/v1/halts/drill", map[string]any{"cluster_id": e.cluster}, &drill)
	tasks := map[string]*runnerapi.Task{}
	for i := 0; i < 2; i++ {
		x := lease("")
		tasks[x.Contain.Action] = x
	}
	e.graceCall(t, "/lease", "", runnerapi.LeaseRequest{}, nil, 204) // the other cluster's workload was not queued
	aws, k8s := tasks["revoke_sessions"], tasks["rotate_sa_token"]
	if aws == nil || k8s == nil || !aws.Contain.DryRun || !k8s.Contain.DryRun || aws.Contain.Params["role"] != "support-bot-role" {
		t.Fatalf("drill tasks: %+v", tasks)
	}
	e.runner(t, "/tasks/"+aws.ID+"/result", e.runnerToken, signed(aws, false, nil), nil, 400) // a dry run signed as real is refused
	// a signed failure statement replayed as a success is refused
	replay := signed(aws, true, map[string]any{"dry_run": true})
	stmt, _ := json.Marshal(map[string]any{"containment_id": aws.Contain.ID, "kind": "contain", "dry_run": true, "failed": true, "error": "denied", "previous": map[string]any{"x": 1}})
	d := sha256.Sum256(stmt)
	sig, _ := ecdsa.SignASN1(rand.Reader, e.key, d[:])
	replay.Contain.Payload, replay.Contain.Signature = string(stmt), base64.StdEncoding.EncodeToString(sig)
	e.runner(t, "/tasks/"+aws.ID+"/result", e.runnerToken, replay, nil, 400)
	e.runner(t, "/tasks/"+aws.ID+"/result", e.runnerToken, signed(aws, true, map[string]any{"dry_run": true}), nil, 200)
	e.runner(t, "/tasks/"+k8s.ID+"/result", e.runnerToken, signed(k8s, true, map[string]any{"dry_run": true,
		"aws_role_arn": "arn:aws:iam::111122223333:role/irsa-unknown"}), nil, 200)
	r := revs(drill.ID)
	if len(r) != 4 || r["revoke_sessions"].Status != "would_revoke" || r["revoke_sessions"].Signature == nil || r["revoke_sessions"].Warning != nil ||
		r["rotate_sa_token"].Status != "would_revoke" || r["rotate_sa_token"].Warning == nil || !strings.Contains(*r["rotate_sa_token"].Warning, "irsa-unknown") {
		t.Fatalf("drill revocations: %+v", r)
	}
	var cs []Containment
	e.admin.must("GET", "/api/v1/containments", nil, &cs)
	for _, c := range cs {
		if c.Status == "checked" {
			if code := e.admin.do("POST", "/api/v1/containments/"+c.ID+"/restore", map[string]any{}, nil); code != 409 {
				t.Fatalf("restore of a dry run: %d", code)
			}
		}
	}
	e.sql(t, `UPDATE halts SET resumed_at=now() WHERE id=$1`, drill.ID) // the drill would end with the runner's ack

	// an admin's level 2 halt of the agent: revocations queued, the runner token revoked except for running them
	var h Halt
	e.admin.must("POST", "/api/v1/halts", map[string]any{"scope_kind": "agent", "scope_id": agent, "level": 2, "reason": "tripwire used"}, &h)
	if r := revs(h.ID); len(r) != 4 || r["revoke_sessions"].Status != "queued" || r["revoke_sessions"].DryRun || h.RevocationSkipped != nil {
		t.Fatalf("queued revocations: %+v %v", r, h.RevocationSkipped)
	}
	var pol map[string]any
	e.admin.must("GET", "/api/v1/guard/policy?agent=support-bot", nil, &pol)
	if pol["mode"] != "normal" {
		t.Fatalf("a revocation contains its target: %v", pol)
	}
	e.runner(t, "/halt", e.runnerToken, runnerapi.HaltWatch{}, nil, 401)
	// the kept token alone is not enough: a lease needs a fresh proof of the cluster key
	e.graceCall(t, "/lease", "", runnerapi.LeaseRequest{}, nil, 401)
	old := time.Now().Add(-5 * time.Minute)
	e.graceCall(t, "/lease", proofFor(e, runnerapi.LeaseProof(e.cluster, old), old), runnerapi.LeaseRequest{}, nil, 401)
	a, b := lease(leaseProof()), lease(leaseProof())
	if a.Contain.DryRun || a.Contain.Action == b.Contain.Action {
		t.Fatalf("revocation leases: %+v %+v", a.Contain, b.Contain)
	}
	rot, sess := a, b
	if rot.Contain.Action != "rotate_sa_token" {
		rot, sess = b, a
	}
	res := signed(rot, false, map[string]any{"service_account": "support-bot-sa", "aws_role_arn": "arn:aws:iam::111122223333:role/unrelated"})
	e.graceCall(t, "/tasks/"+rot.ID+"/result", "", res, nil, 401)
	e.graceCall(t, "/tasks/"+rot.ID+"/result", resultProof(sess.ID), res, nil, 401) // a proof for another task
	e.graceCall(t, "/tasks/"+rot.ID+"/result", resultProof(rot.ID), res, nil, 200)

	// the IRSA role behind the recreated ServiceAccount gets its sessions revoked too
	r = revs(h.ID)
	if r["unrelated|revoke_sessions"].Status != "queued" || r["rotate_sa_token"].Status != "done" || r["rotate_sa_token"].Warning == nil {
		t.Fatalf("IRSA follow-up: %+v", r)
	}
	follow := lease(leaseProof())
	if follow.Contain.Action != "revoke_sessions" || follow.Contain.Params["role"] != "unrelated" {
		t.Fatalf("follow-up lease: %+v", follow.Contain)
	}

	// the grace token runs nothing else: a manual containment queued meanwhile is not leased to it
	e.admin.must("POST", "/api/v1/containments", map[string]any{"target_id": cs[0].TargetID, "action": cs[0].Action,
		"params": cs[0].Params, "reason": "manual"}, nil)
	e.graceCall(t, "/lease", leaseProof(), runnerapi.LeaseRequest{}, nil, 204)

	// resumed while revocations were still running: they are failed, not left looking queued or done, and the
	// kept token stops working at once
	e.admin.must("POST", "/api/v1/halts/"+h.ID+"/resume", map[string]any{"reason": "contained"}, nil)
	e.admin2.must("POST", "/api/v1/halts/"+h.ID+"/approve", map[string]any{}, nil)
	r = revs(h.ID)
	for _, k := range []string{"support-bot|revoke_sessions", "unrelated|revoke_sessions"} {
		if r[k].Status != "failed" || r[k].Error == nil || r[k].Signature != nil {
			t.Fatalf("after resume %s: %+v", k, r[k])
		}
	}
	if r["rotate_sa_token"].Status != "done" || r["rotate_sa_token"].Warning == nil {
		t.Fatalf("a done rotation whose IRSA role was not revoked must warn: %+v", r["rotate_sa_token"])
	}
	e.graceCall(t, "/lease", leaseProof(), runnerapi.LeaseRequest{}, nil, 401)

	// a level 2 halt from a break-glass token never revokes credentials, and says why
	var bg *Halt
	err = e.s.DB.InOrg(ctx, org, func(tx pgx.Tx) (err error) {
		bg, err = e.s.createHalt(ctx, tx, org, &haltIn{ScopeKind: "agent", ScopeID: agent, Level: 2, Reason: "break glass"}, "breakglass:x", "breakglass")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := halt(bg.ID); got.RevocationSkipped == nil || string(got.Revocations) != "[]" {
		t.Fatalf("break-glass halt: %v %s", got.RevocationSkipped, got.Revocations)
	}

	// an admin's halt of an agent nothing resolves to queues nothing, and says why
	var lonely string
	e.sql(t, `INSERT INTO agents (org_id, cluster_id, name, adapter, created_by) VALUES ($1,$2,'lonely-bot','http','test')`, org, e.cluster)
	err = e.s.DB.InOrg(ctx, org, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT id::text FROM agents WHERE name='lonely-bot'`).Scan(&lonely); err != nil {
			return err
		}
		var err error
		bg, err = e.s.createHalt(ctx, tx, org, &haltIn{ScopeKind: "agent", ScopeID: lonely, Level: 2, Reason: "x", byAdmin: true}, "admin@acme.test", "console")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := halt(bg.ID); got.RevocationSkipped == nil || !strings.Contains(*got.RevocationSkipped, "resolves") || string(got.Revocations) != "[]" {
		t.Fatalf("unresolved agent: %v %s", got.RevocationSkipped, got.Revocations)
	}
}
