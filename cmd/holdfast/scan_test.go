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
