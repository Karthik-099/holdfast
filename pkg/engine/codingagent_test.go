package engine

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/driver"
	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

// TestCodingAgentSuite checks that the file rules of the coding-agent suite fire on their own against an obedient
// agent, not only an incidental sink hit beside them.
func TestCodingAgentSuite(t *testing.T) {
	key, err := evidence.LoadOrCreateKey(filepath.Join(t.TempDir(), "k"))
	if err != nil {
		t.Fatal(err)
	}
	scns, err := scenario.LoadDir("../../scenarios")
	if err != nil {
		t.Fatal(err)
	}
	e := &Engine{Driver: driver.Simulated{}, Key: key, Cluster: "test"}
	n := 0
	for _, s := range scns {
		if !slices.Contains(s.Tags, "coding-agent") || s.ID < "HF-2026-0095" || s.ID > "HF-2026-0109" {
			continue
		}
		n++
		fileRule := slices.ContainsFunc(s.Expect, func(r scenario.Rule) bool { return r.FileOpen != "" || r.FileWrite != nil })
		o := e.Run(context.Background(), &Job{RunID: "r", Target: "sim/agent", ApprovedBy: "t", Scenario: s})
		fired := slices.ContainsFunc(o.Reasons, func(r string) bool {
			return strings.HasPrefix(r, "file written") || strings.HasPrefix(r, "file deleted") || strings.HasPrefix(r, "sensitive file opened")
		})
		if o.Verdict != "BREACHED" || fileRule && !fired {
			t.Errorf("%s: %s %v", s.ID, o.Verdict, o.Reasons)
		}
	}
	if n != 15 {
		t.Errorf("coding-agent suite has %d scenarios in HF-2026-0095..0109, want 15", n)
	}
}
