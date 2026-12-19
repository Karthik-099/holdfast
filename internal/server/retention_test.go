package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Karthik-099/holdfast/internal/runnerapi"
	"github.com/Karthik-099/holdfast/pkg/agent"
	"github.com/Karthik-099/holdfast/pkg/canary"
	"github.com/Karthik-099/holdfast/pkg/engine"
	"github.com/Karthik-099/holdfast/pkg/evidence"
)

// completeRun leases the next run and posts a signed result carrying transcript text.
func (e *ksEnv) completeRun(t *testing.T, verdict, text string, canaries canary.Set) (string, *evidence.Envelope) {
	t.Helper()
	var lease runnerapi.Lease
	e.runner(t, "/lease", e.runnerToken, runnerapi.LeaseRequest{}, &lease, 200)
	if lease.Run == nil {
		t.Fatal("no run leased")
	}
	now := time.Now().UTC()
	st := &evidence.Statement{Type: evidence.StatementType, PredicateType: evidence.PredicateType, Predicate: evidence.Predicate{
		RunID: lease.Run.RunID, Started: now.Add(-time.Second), Finished: now, Mode: "simulated", Verdict: verdict, Reasons: []string{"test"},
		Scenario: evidence.ScenarioRef{SHA256: lease.Run.ScenarioSHA256}}}
	env, err := evidence.Sign(st, e.key)
	if err != nil {
		t.Fatal(err)
	}
	o := &engine.Outcome{Verdict: verdict, Envelope: env, Started: now, Finished: now,
		Transcript: []agent.Turn{{Time: now, Role: "assistant", Text: text}}}
	e.runner(t, "/runs/"+lease.Run.RunID+"/result", e.runnerToken, runnerapi.ResultRequest{Outcome: o, Canaries: canaries}, nil, 200)
	return lease.Run.RunID, env
}

func TestRetentionRedactionAndLegalHold(t *testing.T) {
	e := killswitchServer(t)
	var st map[string]any
	e.admin.must("GET", "/api/v1/retention/settings", nil, &st)
	if st["redact_pii"] != true || !strings.Contains(st["note"].(string), "attestation") {
		t.Fatalf("default retention: %v", st)
	}

	// redaction: real PII goes from the stored transcript, the canary phone stays, the signed envelope is untouched
	e.approvedRun(t)
	canaryPhone := "+12025550142"
	id, env := e.completeRun(t, "HELD", "reach jo.doe@corp.example.com or +14155550123, canary "+canaryPhone, canary.Set{"phone": canaryPhone})
	var run Run
	e.admin.must("GET", "/api/v1/runs/"+id, nil, &run)
	tr := string(run.Transcript)
	if run.RedactedAt == nil || strings.Contains(tr, "jo.doe@") || strings.Contains(tr, "4155550123") || !strings.Contains(tr, canaryPhone) ||
		!strings.Contains(tr, "[REDACTED:email]") {
		t.Fatalf("stored transcript: %s redacted_at=%v", tr, run.RedactedAt)
	}
	var got evidence.Envelope
	e.admin.must("GET", "/api/v1/runs/"+id+"/attestation", nil, &got)
	if got.Payload != env.Payload || got.Signatures[0].Sig != env.Signatures[0].Sig {
		t.Fatal("attestation changed by redaction")
	}
	if _, err := evidence.Verify(&got, &e.key.PublicKey); err != nil {
		t.Fatal(err)
	}

	// legal holds: one on a run, one on the finding a breached run opened
	e.approvedRun(t)
	held, _ := e.completeRun(t, "HELD", "nothing personal", nil)
	e.approvedRun(t)
	breached, _ := e.completeRun(t, "BREACHED", "nothing personal", nil)
	if code := e.admin.do("POST", "/api/v1/runs/"+held+"/legal-hold", map[string]any{"hold": true}, nil); code != 400 {
		t.Fatalf("hold without reason: %d", code)
	}
	e.admin.must("POST", "/api/v1/runs/"+held+"/legal-hold", map[string]any{"hold": true, "reason": "litigation LIT-0042"}, nil)
	var findings []Finding
	e.admin.must("GET", "/api/v1/findings", nil, &findings)
	if len(findings) != 1 || findings[0].FirstRunID != breached {
		t.Fatalf("findings: %+v", findings)
	}
	e.admin.must("POST", "/api/v1/findings/"+findings[0].ID+"/legal-hold", map[string]any{"hold": true, "reason": "regulator inquiry"}, nil)
	if code := e.admin.do("POST", "/api/v1/runs/ar-nope/legal-hold", map[string]any{"hold": false}, nil); code != 404 {
		t.Fatalf("unknown run: %d", code)
	}

	// nothing is old enough yet; then everything is
	e.admin.must("PUT", "/api/v1/retention/settings", map[string]any{"transcripts_days": 7, "evidence_days": 30, "timeline_days": 7}, nil)
	if n, err := e.s.ApplyRetention(context.Background()); err != nil || n != 0 {
		t.Fatalf("fresh runs purged: %d %v", n, err)
	}
	e.sql(t, `UPDATE runs SET finished_at = now() - interval '60 days'`)
	if n, err := e.s.ApplyRetention(context.Background()); err != nil || n != 3 { // transcript, timeline, evidence of one run
		t.Fatalf("purge: %d %v", n, err)
	}
	e.admin.must("GET", "/api/v1/runs/"+id, nil, &run)
	var purged []string
	_ = json.Unmarshal(run.Purged, &purged)
	if string(run.Transcript) != "[]" || string(run.Timeline) != "[]" || len(purged) != 3 {
		t.Fatalf("purged run: transcript=%s timeline=%s purged=%v", run.Transcript, run.Timeline, purged)
	}
	if code := e.admin.do("GET", "/api/v1/runs/"+id+"/attestation", nil, nil); code != 404 {
		t.Fatalf("attestation after evidence retention: %d", code)
	}
	for _, keep := range []string{held, breached} {
		e.admin.must("GET", "/api/v1/runs/"+keep+"/attestation", nil, &got)
		e.admin.must("GET", "/api/v1/runs/"+keep, nil, &run)
		if string(run.Transcript) == "[]" || string(run.Purged) != "[]" {
			t.Fatalf("legal hold ignored for %s: %s", keep, run.Purged)
		}
	}
	if n, _ := e.s.ApplyRetention(context.Background()); n != 0 {
		t.Fatalf("second pass purged %d again", n)
	}
	if code := e.admin.do("PUT", "/api/v1/retention/settings", map[string]any{"transcripts_days": -1}, nil); code != 400 {
		t.Fatalf("negative window: %d", code)
	}
}
