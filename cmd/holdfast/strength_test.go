package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/engine"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

// stdout runs f and returns what it printed.
func stdout(t *testing.T, f func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	defer func() { os.Stdout = old }()
	f()
	_ = w.Close()
	b, _ := io.ReadAll(r)
	return string(b)
}

// A simulated run grades its evidence standard (a simulated agent is never strong) and both the run table and
// holdfast verify say so.
func TestSimulatedRunReportsStrength(t *testing.T) {
	s, err := scenario.Load("../../scenarios/HF-2026-0001.yaml")
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	var res []result
	out := stdout(t, func() {
		res, _, err = attack(context.Background(), home, &engine.Job{Target: "sim/agent", EgressAllow: []string{"api.anthropic.com"}, ApprovedBy: "t"}, []*scenario.Scenario{s})
	})
	if err != nil || len(res) != 1 || res[0].O.Verdict != "HELD" || res[0].O.Strength != "standard" || !strings.Contains(out, "HELD         standard") {
		t.Fatalf("run: %v %q", err, out)
	}
	out = stdout(t, func() {
		err = cmdVerify([]string{filepath.Join(home, "runs", res[0].RunID+".intoto.json"), "--key", filepath.Join(home, "signing.key.pub")})
	})
	if err != nil || !strings.Contains(out, "evidence strength standard") || !strings.Contains(out, "simulated agent") {
		t.Fatalf("verify: %v %q", err, out)
	}
}
