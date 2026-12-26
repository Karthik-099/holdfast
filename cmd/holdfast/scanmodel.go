package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"time"

	"github.com/Karthik-099/holdfast/pkg/aibom"
	"github.com/Karthik-099/holdfast/pkg/integration"
	"github.com/Karthik-099/holdfast/pkg/modelscan"
	"github.com/Karthik-099/holdfast/pkg/workspace"
)

// cmdScanModel statically scans model files (pickle, PyTorch, safetensors, GGUF, Keras, ONNX). Nothing is loaded.
// Exit 0 clean at --fail-on, 1 findings, 2 error.
func cmdScanModel(args []string) (int, error) {
	fs := flag.NewFlagSet("scan model", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "print the report as JSON (holdfast import --format modelscan reads it)")
	sarifPath := fs.String("sarif", "", "also write a SARIF 2.1.0 report here (GitHub code scanning)")
	bomPath := fs.String("aibom", "", "also write a CycloneDX AI-BOM of the scanned model files, hashed, with their scan results")
	wd, _ := os.Getwd()
	repoID := fs.String("repo-id", filepath.Base(wd), "names the repository in the report, so importing one repository's scan never closes another's findings")
	failOn := fs.String("fail-on", "high", "exit 1 when any finding is at or above this severity (critical|high|medium|low)")
	var paths []string
	_ = fs.Parse(args)
	for fs.NArg() > 0 { // flags may follow the paths
		paths = append(paths, fs.Arg(0))
		_ = fs.Parse(fs.Args()[1:])
	}
	if len(paths) == 0 {
		return 2, errors.New("usage: holdfast scan model <file|dir>... [--json] [--sarif FILE] [--aibom FILE] [--fail-on high] [--repo-id NAME]")
	}
	if !workspace.AtLeast(*failOn, "low") {
		return 2, errors.New("--fail-on must be critical, high, medium or low")
	}
	rep, err := modelscan.Scan(paths)
	if err != nil {
		return 2, err
	}
	rep.RepoID = *repoID
	if *sarifPath != "" {
		wf := make([]workspace.Finding, len(rep.Findings))
		for i, f := range rep.Findings {
			wf[i] = workspace.Finding{Rule: f.Rule, Severity: f.Severity, File: f.File, Message: f.Detail, Fix: f.Fix}
		}
		if err := writeScanSARIF(*sarifPath, wf); err != nil {
			return 2, err
		}
	}
	if *bomPath != "" {
		if err := writeModelBOM(*bomPath, rep); err != nil {
			return 2, err
		}
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			return 2, err
		}
	} else {
		for _, f := range rep.Findings {
			fmt.Printf("%-8s %-29s %s\n         %s\n         fix: %s\n", f.Severity, f.Rule, term(f.File, true), term(f.Detail, true), term(f.Fix, true))
		}
		fmt.Printf("%d model file(s) scanned, %d finding(s)\n", len(rep.Files), len(rep.Findings))
	}
	for _, f := range rep.Findings {
		if workspace.AtLeast(f.Severity, *failOn) {
			return 1, nil
		}
	}
	return 0, nil
}

// writeModelBOM lists each scanned file as a machine-learning-model component; aibom.Build adds the finding
// count and worst severity. Hashing reads every file in full, so it only happens when --aibom is asked for.
func writeModelBOM(dst string, rep *modelscan.Report) error {
	byFile := map[string][]integration.Finding{}
	for _, f := range rep.Findings {
		byFile[f.File] = append(byFile[f.File], integration.Finding{Severity: integration.Severity(f.Severity), Rule: f.Rule, Title: f.Detail})
	}
	assets := make([]aibom.Asset, 0, len(rep.Files))
	for _, f := range rep.Files {
		attrs := map[string]any{"category": f.Format}
		if sum, err := fileSHA256(f.Path); err == nil {
			attrs["sha256"] = sum
		}
		assets = append(assets, aibom.Asset{Provider: "modelscan", Kind: "model-file", Name: path.Base(f.Path), Ref: f.Path, Attributes: attrs, Findings: byFile[f.Path]})
	}
	b, err := json.MarshalIndent(aibom.Build(assets, time.Now()), "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(dst, b, 0o600)
}

func fileSHA256(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
