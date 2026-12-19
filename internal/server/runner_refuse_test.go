package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/jobsign"
	"github.com/Karthik-099/holdfast/internal/runnerapi"
	"github.com/Karthik-099/holdfast/pkg/engine"
	"github.com/Karthik-099/holdfast/pkg/evidence"
)

// Enrolment pins the job-signing keys; a leased run is signed over what the runner executes and who approved it;
// a refusal fails the run at once with the runner's reason, only for the lease the runner holds.
func TestSignedJobsAndRefusal(t *testing.T) {
	_, admin, ts, _ := connectorServer(t)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	var enr runnerapi.EnrollResponse
	if code := rcall(t, ts.URL, "/enroll", "", runnerapi.EnrollRequest{EnrollToken: "hfe_test", PublicKey: evidence.PublicKeyPEM(&key.PublicKey), Version: "test"}, &enr); code != 200 {
		t.Fatalf("enroll: %d", code)
	}
	if !enr.RequireSignedJobs || enr.JobKeys == nil {
		t.Fatalf("enrolment without job keys: %+v", enr)
	}
	pinned, err := jobsign.PinnedFrom(enr.JobKeys)
	if err != nil {
		t.Fatal(err)
	}

	request := func() string {
		var created struct {
			RunIDs []string `json:"run_ids"`
		}
		admin.must("POST", "/api/v1/runs", map[string]any{"cluster_id": enr.ClusterID, "scenario_ids": []string{"HF-2026-0002"}, "target": "sim/agent"}, &created)
		admin.must("POST", "/api/v1/runs/"+created.RunIDs[0]+"/approve", nil, nil)
		return created.RunIDs[0]
	}
	lease := func() *runnerapi.Job {
		t.Helper()
		var l runnerapi.Lease
		if code := rcall(t, ts.URL, "/lease", enr.RunnerToken, runnerapi.LeaseRequest{}, &l); code != 200 || l.Run == nil || l.Keys == nil {
			t.Fatalf("lease: %d %+v", code, l)
		}
		return l.Run
	}

	id := request()
	j := lease()
	pl, err := pinned.Verify(j, enr.ClusterID, "HF-2026-0002", time.Now())
	if err != nil {
		t.Fatalf("leased job does not verify: %v", err)
	}
	if !slices.Equal(pl.Approvers, []string{"admin@acme.test"}) || pl.RequiredApprovals < 1 || pl.RunID != id {
		t.Fatalf("payload: %+v", pl)
	}
	j.Target = "prod/agent"
	if _, err := pinned.Verify(j, enr.ClusterID, "HF-2026-0002", time.Now()); err == nil {
		t.Fatal("tampered job verified")
	}

	if code := rcall(t, ts.URL, "/runs/"+id+"/refuse", enr.RunnerToken, runnerapi.Refusal{Attempt: j.Attempt + 1, Reason: "x"}, nil); code != 409 {
		t.Fatalf("refusal for another attempt: %d", code)
	}
	if code := rcall(t, ts.URL, "/runs/"+id+"/refuse", "hfr_bogus", runnerapi.Refusal{Attempt: j.Attempt, Reason: "x"}, nil); code != 401 {
		t.Fatalf("refusal without a runner token: %d", code)
	}
	if code := rcall(t, ts.URL, "/runs/"+id+"/refuse", enr.RunnerToken, runnerapi.Refusal{Attempt: j.Attempt, Reason: "local policy: max_severity"}, nil); code != 204 {
		t.Fatalf("refuse: %d", code)
	}
	var r Run
	admin.must("GET", "/api/v1/runs/"+id, nil, &r)
	if r.Status != "failed" || r.Verdict == nil || *r.Verdict != "INCONCLUSIVE" || !strings.Contains(string(r.Reasons), "refused by runner: local policy") {
		t.Fatalf("refused run: %s %v %s", r.Status, r.Verdict, r.Reasons)
	}
	if code := rcall(t, ts.URL, "/runs/"+id+"/refuse", enr.RunnerToken, runnerapi.Refusal{Attempt: j.Attempt, Reason: "again"}, nil); code != 409 {
		t.Fatalf("second refusal: %d", code)
	}
}

func TestScheduleApprover(t *testing.T) {
	for in, want := range map[string]string{
		"schedule:nightly (pre-approved by amy@acme.test)": "amy@acme.test",
		"bob@acme.test": "bob@acme.test",
		"schedule:odd":  "schedule:odd",
	} {
		if got := scheduleApprover(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

// Signed jobs v2: every lease gets a fresh signed nonce, and a result or refusal carrying a superseded lease's
// nonce is discarded (the refusal is still audited). A runner that does not advertise v2 gets v1 jobs.
func TestJobNonce(t *testing.T) {
	s, admin, ts, ctx := connectorServer(t)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	var enr runnerapi.EnrollResponse
	if code := rcall(t, ts.URL, "/enroll", "", runnerapi.EnrollRequest{EnrollToken: "hfe_test", PublicKey: evidence.PublicKeyPEM(&key.PublicKey), Version: "test"}, &enr); code != 200 {
		t.Fatalf("enroll: %d", code)
	}
	pinned, _ := jobsign.PinnedFrom(enr.JobKeys)
	request := func() string {
		var created struct {
			RunIDs []string `json:"run_ids"`
		}
		admin.must("POST", "/api/v1/runs", map[string]any{"cluster_id": enr.ClusterID, "scenario_ids": []string{"HF-2026-0002"}, "target": "sim/agent"}, &created)
		admin.must("POST", "/api/v1/runs/"+created.RunIDs[0]+"/approve", nil, nil)
		return created.RunIDs[0]
	}
	lease := func(v int) *runnerapi.Job {
		t.Helper()
		var l runnerapi.Lease
		if code := rcall(t, ts.URL, "/lease", enr.RunnerToken, runnerapi.LeaseRequest{JobSigning: v}, &l); code != 200 || l.Run == nil {
			t.Fatalf("lease: %d %+v", code, l)
		}
		pl, err := pinned.Verify(l.Run, enr.ClusterID, "HF-2026-0002", time.Now())
		if err != nil || pl.Nonce != l.Run.Nonce {
			t.Fatalf("leased job: %v", err)
		}
		return l.Run
	}
	result := func(j *runnerapi.Job, nonce string) int {
		now := time.Now().UTC()
		env, err := evidence.Sign(&evidence.Statement{Type: evidence.StatementType, PredicateType: evidence.PredicateType,
			Predicate: evidence.Predicate{RunID: j.RunID, Scenario: evidence.ScenarioRef{ID: "HF-2026-0002", SHA256: j.ScenarioSHA256},
				Verdict: "HELD", Started: now, Finished: now}}, key)
		if err != nil {
			t.Fatal(err)
		}
		return rcall(t, ts.URL, "/runs/"+j.RunID+"/result", enr.RunnerToken,
			runnerapi.ResultRequest{Outcome: &engine.Outcome{Verdict: "HELD", Envelope: env}, Nonce: nonce}, nil)
	}

	id := request()
	first := lease(jobsign.Version)
	if !jobsign.ValidNonce(first.Nonce) {
		t.Fatalf("v2 lease without a nonce: %q", first.Nonce)
	}
	if err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE runs SET lease_until = now() - interval '1 second' WHERE id=$1`, id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	second := lease(jobsign.Version)
	if second.RunID != id || second.Nonce == first.Nonce || second.Attempt != first.Attempt+1 {
		t.Fatalf("re-lease: %+v", second)
	}
	// a refusal of the first lease (e.g. the runner saw it replayed) is audited but does not fail the current lease
	if code := rcall(t, ts.URL, "/runs/"+id+"/refuse", enr.RunnerToken, runnerapi.Refusal{Attempt: second.Attempt, Reason: "replayed job", Nonce: first.Nonce}, nil); code != 409 {
		t.Fatalf("stale refusal: %d", code)
	}
	var stale int
	if err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action='run.refused_stale' AND object=$1`, "run/"+id).Scan(&stale)
	}); err != nil || stale != 1 {
		t.Fatalf("stale refusal audit: %d %v", stale, err)
	}
	for _, n := range []string{first.Nonce, "", jobsign.NewNonce()} {
		if code := result(second, n); code != 409 {
			t.Fatalf("result with nonce %q: %d", n, code)
		}
	}
	if code := result(second, second.Nonce); code != 200 {
		t.Fatalf("result for the current lease: %d", code)
	}

	// transition: a runner that does not advertise v2 gets a v1 job without a nonce, and its result is accepted
	request()
	legacy := lease(0)
	if legacy.Nonce != "" {
		t.Fatalf("v1 lease with a nonce: %q", legacy.Nonce)
	}
	if code := result(legacy, ""); code != 200 {
		t.Fatalf("v1 result: %d", code)
	}
}
