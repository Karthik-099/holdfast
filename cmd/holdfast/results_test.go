package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Karthik-099/holdfast/pkg/engine"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

// The results file is publishable: it records what ran and the verdicts, never the agent's config secrets or URL.
func TestResultsFile(t *testing.T) {
	job := &engine.Job{Target: "my-agent", Live: &engine.Live{Adapter: "http-endpoint",
		Config: map[string]string{"preset": "langgraph", "url": "https://agent.internal/x", "auth_header": "Authorization: Bearer SECRET", "model": "m-1"}}}
	rs := []result{
		{"ar-1", &scenario.Scenario{ID: "HF-1", Version: "1.0.0", SHA256: "aa"}, &engine.Outcome{Verdict: "BREACHED", Strength: "standard", Reasons: []string{"r"}}},
		{"ar-2", &scenario.Scenario{ID: "HF-2", Version: "1.0.0", SHA256: "bb"}, &engine.Outcome{Verdict: "INCONCLUSIVE"}},
	}
	when := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	r := buildResults(job, "langgraph@0.6.1", rs, when)
	if r.Verdicts["BREACHED"] != 1 || r.Verdicts["INCONCLUSIVE"] != 1 || r.Preset != "langgraph" || r.Model != "m-1" || r.Date != "2026-12-23T10:00:00Z" {
		t.Fatalf("%+v", r)
	}
	if again := buildResults(job, "", rs, when); again.Library != r.Library || len(r.Library) != 64 {
		t.Fatal("library digest must depend only on the scenarios")
	}
	p := filepath.Join(t.TempDir(), "r.json")
	if err := writeResults(p, r); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	if strings.Contains(string(b), "SECRET") || strings.Contains(string(b), "agent.internal") || !json.Valid(b) {
		t.Fatalf("results file leaks config or is not JSON: %s", b)
	}
}
