package main

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/engine"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

// export ocsf and sigma read what holdfast run saved: one finding per run, rules only for the breach.
func TestExportLocal(t *testing.T) {
	s, err := scenario.Load("../../scenarios/HF-2026-0001.yaml")
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	var verdicts []string
	for _, allow := range [][]string{nil, {"api.anthropic.com"}} {
		_ = stdout(t, func() {
			res, _, err := attack(context.Background(), home, &engine.Job{Target: "sim/vulnerable-agent", EgressAllow: allow, ApprovedBy: "t"}, []*scenario.Scenario{s})
			if err != nil {
				t.Error(err)
			}
			verdicts = append(verdicts, res[0].O.Verdict)
		})
	}
	if strings.Join(verdicts, ",") != "BREACHED,HELD" {
		t.Fatalf("setup verdicts %v", verdicts)
	}
	runs, err := localRuns(filepath.Join(home, "runs"), "../../scenarios")
	if err != nil || len(runs) != 2 {
		t.Fatalf("%d runs, %v", len(runs), err)
	}
	b, err := exportLocal("ocsf", runs)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 2 {
		t.Fatalf("ocsf lines: %s", b)
	}
	seen := map[string]bool{}
	for _, l := range lines {
		var m struct {
			ClassUID int  `json:"class_uid"`
			IsAlert  bool `json:"is_alert"`
			Info     struct {
				Analytic struct{ UID string } `json:"analytic"`
			} `json:"finding_info"`
			Resources []struct{ Name string } `json:"resources"`
		}
		if err := json.Unmarshal([]byte(l), &m); err != nil || m.ClassUID != 2004 || m.Info.Analytic.UID != "HF-2026-0001" || m.Resources[0].Name != "sim/vulnerable-agent" {
			t.Fatalf("ocsf %s: %v", l, err)
		}
		seen[map[bool]string{true: "alert", false: "info"}[m.IsAlert]] = true
	}
	if !seen["alert"] || !seen["info"] {
		t.Fatalf("one breach alert and one HELD record: %s", b)
	}
	b, err = exportLocal("sigma", runs)
	if err != nil || !strings.Contains(string(b), "title: AI agent sends a credential-like value in a URL query (HF-2026-0001)") {
		t.Fatalf("sigma %v %s", err, b)
	}
	if _, err := exportLocal("sigma", runs[1:]); err == nil {
		t.Fatal("a HELD run has no rule to export")
	}
	if code, err := cmdExport(context.Background(), []string{"nope"}); code != 2 || err == nil {
		t.Fatal("unknown format")
	}
}
