package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Karthik-099/holdfast/pkg/codescan"
	"github.com/Karthik-099/holdfast/pkg/workspace"
)

// cmdScanCode statically scans Python, TypeScript/JavaScript and Go source for LLM and agent security risks.
// Exit 0 clean at --fail-on, 1 findings, 2 error.
func cmdScanCode(args []string) (int, error) {
	fs := flag.NewFlagSet("scan code", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "print findings as JSON")
	sarifPath := fs.String("sarif", "", "also write a SARIF 2.1.0 report here (GitHub code scanning; holdfast import --format sarif reads it)")
	failOn := fs.String("fail-on", "high", "exit 1 when any finding is at or above this severity (critical|high|medium|low)")
	diff := fs.String("diff", "", "only report findings on lines changed since this git ref (e.g. origin/main), for pull requests")
	var paths []string
	_ = fs.Parse(args)
	for fs.NArg() > 0 { // flags may follow the paths
		paths = append(paths, fs.Arg(0))
		_ = fs.Parse(fs.Args()[1:])
	}
	if len(paths) == 0 {
		paths = []string{"."}
	}
	if !workspace.AtLeast(*failOn, "low") {
		return 2, errors.New("--fail-on must be critical, high, medium or low")
	}
	var changed map[string]map[int]bool
	if *diff != "" {
		var err error
		if changed, err = codescan.ChangedLines(".", *diff); err != nil {
			return 2, err
		}
		// diff names are relative to the current directory; a finding under any other spelling of its path
		// would never match and would pass the gate unseen
		cwd, err := os.Getwd()
		if err != nil {
			return 2, err
		}
		for i, p := range paths {
			abs, err := filepath.Abs(p)
			if err != nil {
				return 2, err
			}
			rel, err := filepath.Rel(cwd, abs)
			if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				return 2, fmt.Errorf("--diff: %s is outside the current directory; run from the repository and scan paths inside it", p)
			}
			paths[i] = rel
		}
	}
	findings, err := codescan.Scan(paths)
	if err != nil {
		return 2, err
	}
	if changed != nil {
		findings = codescan.FilterChanged(findings, changed)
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
			fmt.Printf("%-8s %-33s %s\n         %s (%s)\n         fix: %s\n", f.Severity, f.Rule, term(loc, true), term(f.Message, true), f.CWE, term(f.Fix, true))
		}
		skipped := 0
		for _, f := range findings {
			if f.Rule == "code/scan-skipped" {
				skipped++
			}
		}
		fmt.Printf("%d finding(s), %d file(s) not scanned\n", len(findings), skipped)
	}
	for _, f := range findings {
		if workspace.AtLeast(f.Severity, *failOn) {
			return 1, nil
		}
	}
	return 0, nil
}
