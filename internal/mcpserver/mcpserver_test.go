package mcpserver

import (
	"bufio"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Karthik-099/holdfast"
	"github.com/Karthik-099/holdfast/pkg/integration"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

func TestServe(t *testing.T) {
	scns, err := scenario.LoadFS(holdfast.Scenarios, "scenarios")
	if err != nil || len(scns) == 0 {
		t.Fatal(err)
	}
	rules, _ := integration.ParseRules(holdfast.Rules)
	home := t.TempDir()
	s := &Server{Scenarios: scns, Rules: rules, Home: home}
	in := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run_scenario","arguments":{"scenario_id":"HF-2026-0002","approve":false}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"run_scenario","arguments":{"scenario_id":"HF-2026-0002","approve":true}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"nope"}`,
	}, "\n")
	var out strings.Builder
	if err := s.Serve(context.Background(), strings.NewReader(in), &out); err != nil {
		t.Fatal(err)
	}
	var resps []map[string]any
	sc := bufio.NewScanner(strings.NewReader(out.String()))
	for sc.Scan() {
		var m map[string]any
		_ = json.Unmarshal(sc.Bytes(), &m)
		resps = append(resps, m)
	}
	if len(resps) != 5 { // the notification gets no reply
		t.Fatalf("responses: %d\n%s", len(resps), out.String())
	}
	if tools := resps[1]["result"].(map[string]any)["tools"].([]any); len(tools) != 4 {
		t.Fatalf("tools without remote: %d", len(tools))
	}
	if r := resps[2]["result"].(map[string]any); r["isError"] != true {
		t.Fatalf("unapproved run executed: %v", r)
	}
	text := resps[3]["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	var run struct {
		Verdict     string `json:"verdict"`
		Strength    string `json:"evidence_strength"`
		Attestation string `json:"attestation"`
		Conditions  []struct {
			Name, State string
		} `json:"conditions"`
	}
	if err := json.Unmarshal([]byte(text), &run); err != nil || run.Verdict != "BREACHED" || run.Strength == "" || len(run.Conditions) == 0 {
		t.Fatalf("run: %v %s", err, text)
	}
	v, err := s.verifyEvidence(context.Background(), json.RawMessage(`{"path":"`+run.Attestation+`"}`))
	if err != nil || !strings.Contains(v, `"valid": true`) {
		t.Fatalf("verify: %v %s", err, v)
	}
	if filepath.Dir(run.Attestation) != filepath.Join(home, "runs") {
		t.Fatal(run.Attestation)
	}
	if resps[4]["error"].(map[string]any)["code"].(float64) != -32601 {
		t.Fatal(resps[4])
	}
}
