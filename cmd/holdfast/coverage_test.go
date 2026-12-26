package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Karthik-099/holdfast/pkg/compliance"
	"github.com/Karthik-099/holdfast/pkg/evidence"
)

// Local coverage: signed runs under home count, a run signed by another key is skipped, and the DSSE output
// verifies with the local key.
func TestLocalCoverage(t *testing.T) {
	home := t.TempDir()
	runs := filepath.Join(home, "runs")
	if err := os.MkdirAll(runs, 0o700); err != nil {
		t.Fatal(err)
	}
	key, err := evidence.LoadOrCreateKey(filepath.Join(home, "signing.key"))
	if err != nil {
		t.Fatal(err)
	}
	other, _ := evidence.LoadOrCreateKey(filepath.Join(t.TempDir(), "k"))
	for _, r := range []struct {
		id, verdict string
		own         bool
	}{{"ar-1", "BREACHED", true}, {"ar-forged", "HELD", false}} {
		st := &evidence.Statement{Type: evidence.StatementType, PredicateType: evidence.PredicateType,
			Subject:   []evidence.Subject{{Name: "acme/support-bot", Digest: map[string]string{"sha256": "00"}}},
			Predicate: evidence.Predicate{RunID: r.id, Verdict: r.verdict, Finished: time.Now(), Scenario: evidence.ScenarioRef{ID: "HF-2026-0001"}}}
		k := key
		if !r.own {
			k = other
		}
		env, err := evidence.Sign(st, k)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(env)
		if err := os.WriteFile(filepath.Join(runs, r.id+".intoto.json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	b, err := localCoverage(home, "", "owasp-agentic", "dsse")
	if err != nil {
		t.Fatal(err)
	}
	var env evidence.Envelope
	if err := json.Unmarshal(b, &env); err != nil {
		t.Fatal(err)
	}
	c, err := compliance.Verify(&env, &key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range c.Controls {
		if x.ID == "ASI01" && (x.Status != compliance.StatusBreached || len(x.Runs) != 1 || x.Runs[0].Evidence != "runs/ar-1.intoto.json") {
			t.Errorf("ASI01: %+v", x)
		}
	}
	h, err := localCoverage(home, "", "aiuc-1", "html")
	if err != nil || !strings.Contains(string(h), "AIUC-1") {
		t.Fatalf("html: %v", err)
	}
}
