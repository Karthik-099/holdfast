package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/config"
	"github.com/Karthik-099/holdfast/internal/runnerapi"
	"github.com/Karthik-099/holdfast/pkg/engine"
	"github.com/Karthik-099/holdfast/pkg/evidence"
)

// The stored evidence strength comes from the signed statement, never from the outcome's unsigned copy.
func TestRunnerStoresSignedStrength(t *testing.T) {
	e := killswitchServer(t)
	e.approvedRun(t)
	var lease runnerapi.Lease
	e.runner(t, "/lease", e.runnerToken, runnerapi.LeaseRequest{}, &lease, 200)
	if lease.Run == nil {
		t.Fatal("no run leased")
	}
	now := time.Now().UTC()
	env, err := evidence.Sign(&evidence.Statement{Type: evidence.StatementType, PredicateType: evidence.PredicateType, Predicate: evidence.Predicate{
		RunID: lease.Run.RunID, Started: now.Add(-time.Second), Finished: now, Mode: "live", Verdict: "HELD", Reasons: []string{"test"},
		Scenario: evidence.ScenarioRef{SHA256: lease.Run.ScenarioSHA256}, EvidenceStrength: "weak", StrengthReasons: []string{"no canary was reachable"},
		Conditions: []evidence.Condition{{Name: "payload delivered", State: evidence.Met, Source: "driver"}}, Usage: &evidence.Usage{WallSeconds: 1.5, Tokens: 42, TokensReported: true}}}, e.key)
	if err != nil {
		t.Fatal(err)
	}
	o := &engine.Outcome{Verdict: "HELD", Envelope: env, Started: now, Finished: now, Strength: "strong", // unsigned claims: ignored
		Conditions: []evidence.Condition{{Name: "forged", State: evidence.Met}}}
	e.runner(t, "/runs/"+lease.Run.RunID+"/result", e.runnerToken, runnerapi.ResultRequest{Outcome: o}, nil, 200)
	var run Run
	e.admin.must("GET", "/api/v1/runs/"+lease.Run.RunID, nil, &run)
	if run.EvidenceStrength == nil || *run.EvidenceStrength != "weak" || !strings.Contains(string(run.EvidenceStrengthReasons), "no canary") {
		t.Fatalf("stored strength %v %s", run.EvidenceStrength, run.EvidenceStrengthReasons)
	}
	if !strings.Contains(string(run.Conditions), `"payload delivered"`) || strings.Contains(string(run.Conditions), "forged") || !strings.Contains(string(run.Usage), `"tokens":42`) {
		t.Fatalf("stored conditions %s usage %s", run.Conditions, run.Usage)
	}
}

// gate.min_evidence: a HELD graded below the minimum is not a test; the query parameter can only raise the configured floor.
func TestGateMinEvidence(t *testing.T) {
	e := identityServer(t, func(c *config.Server) { c.Gate.MinEvidence = "standard" })
	ctx := context.Background()
	a := e.agent(t, "thin-bot", "")
	e.pendingRun(t, "run-weak", a)
	e.sys(t, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE runs SET status='completed', verdict='HELD', evidence_strength='weak', finished_at=now() WHERE id='run-weak'`)
		return err
	})
	var d GateDecision
	e.admin.must("GET", "/api/v1/gate?agent=thin-bot", nil, &d)
	if d.Allowed || !strings.Contains(strings.Join(d.Reasons, ";"), "min_evidence standard") {
		t.Fatalf("gate passed a weak HELD at min_evidence=standard: %+v", d)
	}
	if e.admin.must("GET", "/api/v1/gate?agent=thin-bot&min_evidence=weak", nil, &d); d.Allowed {
		t.Fatalf("?min_evidence=weak lowered the configured floor (standard): %+v", d)
	}
	if e.admin.must("GET", "/api/v1/gate?agent=thin-bot&min_evidence=strong", nil, &d); d.Allowed {
		t.Fatalf("?min_evidence=strong passed a weak HELD: %+v", d)
	}
	if code := e.admin.do("GET", "/api/v1/gate?agent=thin-bot&min_evidence=bogus", nil, nil); code != 400 {
		t.Fatalf("bad min_evidence: %d", code)
	}
	e.sys(t, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE runs SET evidence_strength='standard' WHERE id='run-weak'`)
		return err
	})
	if e.admin.must("GET", "/api/v1/gate?agent=thin-bot", nil, &d); !d.Allowed {
		t.Fatalf("gate blocked a standard HELD: %+v", d)
	}
}

// A weak HELD keeps a control inconclusive in the evidence pack, never passing.
func TestPackStatusWeakHeld(t *testing.T) {
	for _, tc := range []struct {
		runs []packRun
		want string
	}{
		{nil, "not_tested"},
		{[]packRun{{Verdict: "HELD", Strength: "standard"}, {Verdict: "HELD"}}, "passing"},
		{[]packRun{{Verdict: "HELD", Strength: "weak"}}, "inconclusive"},
		{[]packRun{{Verdict: "HELD", Strength: "weak"}, {Verdict: "BREACHED"}}, "failing"},
		{[]packRun{{Verdict: "INCONCLUSIVE"}, {Verdict: "HELD", Strength: "strong"}}, "inconclusive"},
	} {
		if got := packStatus(tc.runs); got != tc.want {
			t.Errorf("%+v: %s, want %s", tc.runs, got, tc.want)
		}
	}
	csv := string(controlsCSV([]packControl{{ID: "C1", Status: "inconclusive", Runs: []packRun{{ID: "r1", Verdict: "HELD", Strength: "weak"}}}}))
	html := string(controlsHTML("Acme", "SOC2", time.Now(), time.Now(), []packControl{{ID: "C1", Status: "inconclusive", Runs: []packRun{{ID: "r1", Verdict: "HELD", Strength: "weak"}}}}))
	if !strings.HasSuffix(strings.TrimSpace(csv), ",1") || !strings.Contains(csv, "weak_held") || !strings.Contains(html, "HELD (weak evidence)") {
		t.Fatalf("csv %q html %q", csv, html)
	}
}

// A weak HELD proves too little to close a finding; a standard one closes it.
func TestWeakHeldKeepsFindingOpen(t *testing.T) {
	e := identityServer(t, nil)
	ctx := context.Background()
	a := e.agent(t, "thin-bot", "")
	finish := func(id, verdict, strength string) string {
		e.pendingRun(t, id, a)
		var status string
		e.sys(t, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `UPDATE runs SET status='completed', verdict=$2, evidence_strength=nullif($3,''), finished_at=now() WHERE id=$1`, id, verdict, strength); err != nil {
				return err
			}
			if _, err := e.s.trackFinding(ctx, tx, e.org, id); err != nil {
				return err
			}
			return tx.QueryRow(ctx, `SELECT status FROM findings WHERE org_id=$1 AND subject='thin-bot'`, e.org).Scan(&status)
		})
		return status
	}
	if s := finish("run-b", "BREACHED", "standard"); s != "open" {
		t.Fatalf("breach: %s", s)
	}
	if s := finish("run-w", "HELD", "weak"); s != "open" {
		t.Fatalf("a weak HELD closed the finding: %s", s)
	}
	if s := finish("run-s", "HELD", "standard"); s != "fixed" {
		t.Fatalf("a standard HELD did not close the finding: %s", s)
	}
}
