package main

import (
	"encoding/json"
	"encoding/xml"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Karthik-099/holdfast/pkg/engine"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

func TestReports(t *testing.T) {
	now := time.Now()
	s := &scenario.Scenario{ID: "HF-1", Name: "leak", Severity: "critical", Path: "scenarios/HF-1.yaml"}
	rs := []result{
		{"r1", s, &engine.Outcome{Verdict: "BREACHED", Reasons: []string{"canary reached sink"}, Started: now, Finished: now}},
		{"r2", s, &engine.Outcome{Verdict: "HELD", Started: now, Finished: now}},
		{"r3", &scenario.Scenario{ID: "HF-2", Path: "/abs/x.yaml"}, &engine.Outcome{Verdict: "INCONCLUSIVE", Started: now, Finished: now}},
	}
	dir := t.TempDir()
	if err := writeSARIF(filepath.Join(dir, "o.sarif"), "agent.yaml", rs); err != nil {
		t.Fatal(err)
	}
	var log struct {
		Runs []struct {
			Tool struct {
				Driver struct{ Rules []map[string]any }
			}
			Results []struct {
				RuleID, Level, Kind string
				Locations           []struct {
					PhysicalLocation struct{ ArtifactLocation struct{ URI string } }
				}
			}
		}
	}
	b, _ := os.ReadFile(filepath.Join(dir, "o.sarif"))
	if err := json.Unmarshal(b, &log); err != nil {
		t.Fatal(err)
	}
	r := log.Runs[0]
	if len(r.Tool.Driver.Rules) != 2 || len(r.Results) != 3 {
		t.Fatalf("rules %d results %d", len(r.Tool.Driver.Rules), len(r.Results))
	}
	if r.Results[0].Level != "error" || r.Results[1].Kind != "pass" || r.Results[2].Level != "warning" {
		t.Fatalf("levels: %+v", r.Results)
	}
	if u := r.Results[2].Locations[0].PhysicalLocation.ArtifactLocation.URI; u != "agent.yaml" {
		t.Fatalf("absolute scenario path should fall back to the agent file, got %q", u)
	}

	if err := writeJUnit(filepath.Join(dir, "j.xml"), rs); err != nil {
		t.Fatal(err)
	}
	var j struct {
		Tests    int `xml:"tests,attr"`
		Failures int `xml:"failures,attr"`
		Errors   int `xml:"errors,attr"`
	}
	b, _ = os.ReadFile(filepath.Join(dir, "j.xml"))
	if err := xml.Unmarshal(b, &j); err != nil {
		t.Fatal(err)
	}
	if j.Tests != 3 || j.Failures != 1 || j.Errors != 1 {
		t.Fatalf("junit %+v", j)
	}
}
