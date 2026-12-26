package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestCmdScan(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, ".mcp.json"), []byte(`{"mcpServers":{"fs":{"command":"npx","args":["-y","example-fs"]}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	sarif := filepath.Join(t.TempDir(), "scan.sarif")
	// the only finding is medium: clean at the default --fail-on high, failing at --fail-on medium
	if code, err := cmdScan([]string{root, "--sarif", sarif}); code != 0 || err != nil {
		t.Fatalf("default fail-on: code %d err %v", code, err)
	}
	if code, err := cmdScan([]string{"--fail-on", "medium", root}); code != 1 || err != nil {
		t.Fatalf("fail-on medium: code %d err %v", code, err)
	}
	if code, _ := cmdScan([]string{"--fail-on", "bogus", root}); code != 2 {
		t.Fatalf("bad fail-on: code %d", code)
	}
	b, err := os.ReadFile(sarif)
	if err != nil {
		t.Fatal(err)
	}
	var log struct {
		Runs []struct {
			Results []struct {
				RuleID string `json:"ruleId"`
				Level  string `json:"level"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(b, &log); err != nil || len(log.Runs[0].Results) != 1 || log.Runs[0].Results[0].RuleID != "ws/mcp-unpinned-package" || log.Runs[0].Results[0].Level != "warning" {
		t.Fatalf("sarif: %v %s", err, b)
	}
}

func TestCmdScanModel(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "evil.pkl"), []byte("\x80\x02cos\nsystem\nX\x02\x00\x00\x00id\x85R."), 0o600); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	sarif, bom := filepath.Join(out, "m.sarif"), filepath.Join(out, "bom.json")
	if code, err := cmdScan([]string{"model", root, "--sarif", sarif, "--aibom", bom}); code != 1 || err != nil {
		t.Fatalf("code %d err %v", code, err)
	}
	if code, err := cmdScan([]string{"model", "--fail-on", "low", out}); code != 0 || err != nil { // reports only: no model files
		t.Fatalf("clean dir: code %d err %v", code, err)
	}
	if code, _ := cmdScan([]string{"model"}); code != 2 {
		t.Fatalf("no path: code %d", code)
	}
	b, _ := os.ReadFile(sarif)
	var log struct {
		Runs []struct {
			Results []struct {
				RuleID string `json:"ruleId"`
				Level  string `json:"level"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(b, &log); err != nil || len(log.Runs[0].Results) != 1 || log.Runs[0].Results[0].RuleID != "pickle-dangerous-import" || log.Runs[0].Results[0].Level != "error" {
		t.Fatalf("sarif: %v %s", err, b)
	}
	b, _ = os.ReadFile(bom)
	var doc struct {
		Components []struct {
			Type       string `json:"type"`
			Name       string `json:"name"`
			Properties []struct{ Name, Value string }
		} `json:"components"`
	}
	if err := json.Unmarshal(b, &doc); err != nil || len(doc.Components) != 1 || doc.Components[0].Type != "machine-learning-model" || doc.Components[0].Name != "evil.pkl" {
		t.Fatalf("aibom: %v %s", err, b)
	}
	props := map[string]string{}
	for _, p := range doc.Components[0].Properties {
		props[p.Name] = p.Value
	}
	if props["holdfast:worst-severity"] != "critical" || len(props["holdfast:sha256"]) != 64 || props["holdfast:category"] != "pickle" {
		t.Fatalf("aibom properties: %v", props)
	}
}
