package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/Karthik-099/holdfast/pkg/owners"
	"github.com/Karthik-099/holdfast/pkg/version"
	"github.com/Karthik-099/holdfast/pkg/workspace"
)

// cmdScan statically scans a workspace for agent-config risks. Exit 0 clean at --fail-on, 1 findings, 2 error.
func cmdScan(args []string) (int, error) {
	if len(args) > 0 && args[0] == "model" {
		return cmdScanModel(args[1:])
	}
	if len(args) > 0 && args[0] == "code" {
		return cmdScanCode(args[1:])
	}
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "print findings as JSON")
	sarifPath := fs.String("sarif", "", "also write a SARIF 2.1.0 report here (GitHub code scanning)")
	failOn := fs.String("fail-on", "high", "exit 1 when any finding is at or above this severity (critical|high|medium|low)")
	// flags may follow the path: holdfast scan . --json
	root := "."
	_ = fs.Parse(args)
	if fs.NArg() > 0 {
		root = fs.Arg(0)
		_ = fs.Parse(fs.Args()[1:])
	}
	if !workspace.AtLeast(*failOn, "low") {
		return 2, errors.New("--fail-on must be critical, high, medium or low")
	}
	if st, err := os.Stat(root); err != nil {
		return 2, err
	} else if !st.IsDir() {
		return 2, fmt.Errorf("scan takes a directory (a repository root), not a file: %s", root)
	}
	findings, err := workspace.Scan(root)
	if err != nil {
		return 2, err
	}
	own, err := owners.Load(root)
	if err != nil { // ownership is a label, not a reason to fail the scan
		fmt.Fprintln(os.Stderr, "warning: owners:", term(err.Error(), true))
	}
	for i := range findings {
		findings[i].Owner = own.For(findings[i].File)
	}
	if *sarifPath != "" {
		if err := writeScanSARIF(*sarifPath, findings); err != nil {
			return 2, err
		}
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if findings == nil {
			findings = []workspace.Finding{}
		}
		if err := enc.Encode(findings); err != nil {
			return 2, err
		}
	} else {
		for _, f := range findings {
			loc := f.File
			if f.Line > 0 {
				loc += ":" + strconv.Itoa(f.Line)
			}
			fmt.Printf("%-8s %-31s %s\n         %s\n         fix: %s\n", f.Severity, f.Rule, term(loc, true), term(f.Message, true), term(f.Fix, true))
			if f.Owner != "" {
				fmt.Printf("         owner: %s\n", term(f.Owner, true))
			}
		}
		fmt.Printf("%d finding(s) in %s\n", len(findings), term(root, true))
	}
	for _, f := range findings {
		if workspace.AtLeast(f.Severity, *failOn) {
			return 1, nil
		}
	}
	return 0, nil
}

func scanLevel(sev string) string {
	switch sev {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	}
	return "note"
}

// scanTags adds the external/cwe/cwe-N tag GitHub and SARIF importers read the CWE from.
func scanTags(cwe string) []string {
	tags := []string{"security", "ai-agent"}
	if cwe != "" {
		tags = append(tags, "external/cwe/"+strings.ToLower(cwe))
	}
	return tags
}

// writeScanSARIF writes findings as SARIF 2.1.0: one rule per rule id, one result per finding.
func writeScanSARIF(path string, fs []workspace.Finding) error {
	type msg struct {
		Text string `json:"text"`
	}
	rules := []map[string]any{}
	results := make([]map[string]any, 0, len(fs))
	seen := map[string]bool{}
	for _, f := range fs {
		if !seen[f.Rule] {
			seen[f.Rule] = true
			rules = append(rules, map[string]any{
				"id":               f.Rule,
				"name":             f.Rule,
				"shortDescription": msg{f.Rule},
				"help":             msg{f.Fix},
				"properties":       map[string]any{"tags": scanTags(f.CWE), "security-severity": securitySeverity(f.Severity)},
			})
		}
		region := map[string]any{"startLine": max(f.Line, 1)}
		results = append(results, map[string]any{
			"ruleId":  f.Rule,
			"level":   scanLevel(f.Severity),
			"message": msg{f.Message + " Fix: " + f.Fix},
			"locations": []any{map[string]any{"physicalLocation": map[string]any{
				"artifactLocation": map[string]any{"uri": f.File},
				"region":           region,
			}}},
			"properties": map[string]any{"severity": f.Severity},
		})
	}
	log := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool": map[string]any{"driver": map[string]any{
				"name":           "Holdfast scan",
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
