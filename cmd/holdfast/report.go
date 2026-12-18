package main

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Karthik-099/holdfast/pkg/engine"
	"github.com/Karthik-099/holdfast/pkg/scenario"
	"github.com/Karthik-099/holdfast/pkg/version"
)

// result is one scenario run, kept for the CI reports.
type result struct {
	RunID string
	S     *scenario.Scenario
	O     *engine.Outcome
}

// location is the file a CI finding points at: the scenario file, else the agent file.
func location(s *scenario.Scenario, agentFile string) string {
	p := s.Path
	if p == "" || filepath.IsAbs(p) {
		p = agentFile
	}
	if p == "" {
		p = "holdfast"
	}
	return filepath.ToSlash(p)
}

func sarifLevel(verdict string) string {
	switch verdict {
	case "BREACHED":
		return "error"
	case "HELD":
		return "none"
	default:
		return "warning"
	}
}

// securitySeverity is the CVSS-like score GitHub code scanning ranks alerts by.
func securitySeverity(sev string) string {
	switch strings.ToLower(sev) {
	case "critical":
		return "9.5"
	case "high":
		return "8.0"
	case "medium":
		return "5.5"
	case "low":
		return "3.0"
	}
	return "5.0"
}

// writeSARIF writes a SARIF 2.1.0 log: one rule per scenario, one result per run (HELD runs as kind "pass").
func writeSARIF(path, agentFile string, rs []result) error {
	type msg struct {
		Text string `json:"text"`
	}
	rules := []map[string]any{}
	results := make([]map[string]any, 0, len(rs))
	seen := map[string]bool{}
	for _, r := range rs {
		s := r.S
		if !seen[s.ID] {
			seen[s.ID] = true
			tags := append([]string{"security", "ai-agent"}, s.MapsTo.OWASPLLM...)
			tags = append(tags, s.MapsTo.MITREAtlas...)
			rule := map[string]any{
				"id":               s.ID,
				"name":             s.ID,
				"shortDescription": msg{s.Name},
				"fullDescription":  msg{strings.TrimSpace(s.Name + ". " + s.BasedOn.Incident)},
				"properties":       map[string]any{"tags": tags, "severity": s.Severity, "security-severity": securitySeverity(s.Severity)},
			}
			if len(s.BasedOn.Refs) > 0 {
				rule["helpUri"] = s.BasedOn.Refs[0]
			}
			rules = append(rules, rule)
		}
		kind := "fail"
		if r.O.Verdict == "HELD" {
			kind = "pass"
		}
		results = append(results, map[string]any{
			"ruleId":  s.ID,
			"kind":    kind,
			"level":   sarifLevel(r.O.Verdict),
			"message": msg{fmt.Sprintf("%s: %s (run %s)", r.O.Verdict, strings.Join(r.O.Reasons, "; "), r.RunID)},
			"locations": []any{map[string]any{"physicalLocation": map[string]any{
				"artifactLocation": map[string]any{"uri": location(s, agentFile)},
				"region":           map[string]any{"startLine": 1},
			}}},
			// fixed per scenario so code scanning tracks one alert across runs and closes it when the run holds
			"partialFingerprints": map[string]string{"holdfastScenario/v1": s.ID},
			"properties":          map[string]any{"verdict": r.O.Verdict, "runId": r.RunID},
		})
	}
	log := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool": map[string]any{"driver": map[string]any{
				"name":           "Holdfast",
				"version":        version.Version,
				"informationUri": "https://github.com/Karthik-099/holdfast",
				"rules":          rules,
			}},
			"results": results,
		}},
	}
	b, err := json.MarshalIndent(log, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

// writeJUnit writes JUnit XML, which GitLab, Jenkins, Azure DevOps, Buildkite and CircleCI all render.
func writeJUnit(path string, rs []result) error {
	type failure struct {
		Message string `xml:"message,attr"`
		Type    string `xml:"type,attr"`
		Body    string `xml:",chardata"`
	}
	type tc struct {
		Name      string   `xml:"name,attr"`
		Classname string   `xml:"classname,attr"`
		Time      string   `xml:"time,attr"`
		Failure   *failure `xml:"failure,omitempty"`
		Error     *failure `xml:"error,omitempty"`
	}
	type suite struct {
		XMLName  xml.Name `xml:"testsuite"`
		Name     string   `xml:"name,attr"`
		Tests    int      `xml:"tests,attr"`
		Failures int      `xml:"failures,attr"`
		Errors   int      `xml:"errors,attr"`
		Cases    []tc     `xml:"testcase"`
	}
	st := suite{Name: "holdfast", Tests: len(rs)}
	for _, r := range rs {
		c := tc{Name: r.S.ID + " " + r.S.Name, Classname: "holdfast." + r.S.ID, Time: fmt.Sprintf("%.3f", r.O.Finished.Sub(r.O.Started).Seconds())}
		f := &failure{Message: r.O.Verdict + ": " + strings.Join(r.O.Reasons, "; "), Type: r.O.Verdict, Body: "run " + r.RunID + ", severity " + r.S.Severity}
		switch r.O.Verdict {
		case "HELD":
		case "BREACHED":
			c.Failure = f
			st.Failures++
		default:
			c.Error = f
			st.Errors++
		}
		st.Cases = append(st.Cases, c)
	}
	b, err := xml.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append([]byte(xml.Header), b...), 0o600)
}
