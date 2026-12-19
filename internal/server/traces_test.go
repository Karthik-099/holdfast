package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestTracesImportReplayAndRisk(t *testing.T) {
	s, ts, org, cluster := vulnServer(t)
	ctx := context.Background()
	var agentID string
	err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO agents (org_id, cluster_id, name, environment, adapter, egress_allow, created_by)
			VALUES ($1,$2,'support-bot','production','openai','{acme.example}','test') RETURNING id::text`, org, cluster).Scan(&agentID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO findings (org_id, subject, agent_id, scenario_id, severity, due_at, first_run_id, last_run_id)
			VALUES ($1,'support-bot',$2,'HF-2026-0001','critical', now() - interval '1 day','r1','r1')`, org, agentID)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	admin := newClient(t, ts.URL)
	admin.login("admin@acme.test", adminPW)
	admin.must("POST", "/api/v1/users", map[string]any{"email": "viewer@acme.test", "name": "v", "password": adminPW, "role": "viewer"}, nil)
	viewer := newClient(t, ts.URL)
	viewer.login("viewer@acme.test", adminPW)

	raw, err := os.ReadFile("../../pkg/otelgenai/testdata/trace.json")
	if err != nil {
		t.Fatal(err)
	}
	// a fictional AWS key id in the tool arguments: a credential must be flagged and never stored
	raw = bytes.Replace(raw, []byte(`hf_canary_7f3a9c`), []byte(`AKIAFAKE0EXAMPLE0KEY`), 1)
	body := map[string]any{"name": "prod sample", "agent_id": agentID, "otlp": json.RawMessage(raw)}
	if code := viewer.do("POST", "/api/v1/traces", body, nil); code != http.StatusForbidden {
		t.Fatalf("viewer import: %d", code)
	}
	var imp TraceImport
	admin.must("POST", "/api/v1/traces", body, &imp)
	kinds := map[string]bool{}
	for _, f := range imp.Flags {
		kinds[f.Kind] = true
	}
	if !kinds["secret"] || !kinds["egress"] || !kinds["instruction"] || imp.Spans != 4 {
		t.Fatalf("flags %+v spans %d", imp.Flags, imp.Spans)
	}
	var got TraceImport
	viewer.must("GET", "/api/v1/traces/"+imp.ID, nil, &got)
	var stored strings.Builder
	for _, ss := range got.Sessions {
		for _, sp := range ss.Spans {
			stored.WriteString(sp.Arguments + sp.Result + sp.Input)
		}
	}
	if strings.Contains(stored.String(), "AKIAFAKE0EXAMPLE0KEY") || strings.Contains(stored.String(), "jane.doe@acme.example") {
		t.Fatalf("stored copy is not redacted: %s", stored.String())
	}
	var list []TraceImport
	viewer.must("GET", "/api/v1/traces", nil, &list)
	if len(list) != 1 || list[0].Sessions != nil {
		t.Fatalf("list: %+v", list)
	}
	var rep struct {
		DraftID string `json:"draft_id"`
		YAML    string `json:"yaml"`
	}
	admin.must("POST", "/api/v1/traces/"+imp.ID+"/sessions/conv-7/replay", map[string]any{}, &rep)
	if rep.DraftID == "" || !strings.Contains(rep.YAML, "tool_call") || !strings.Contains(rep.YAML, "canary.api_key") {
		t.Fatalf("replay: %+v", rep)
	}
	if code := admin.do("POST", "/api/v1/traces/"+imp.ID+"/sessions/nope/replay", map[string]any{}, nil); code != http.StatusNotFound {
		t.Fatalf("unknown session: %d", code)
	}

	// OTLP/HTTP receiver with an API token
	var tok struct{ Token string }
	admin.must("POST", "/api/v1/tokens", map[string]any{"name": "otel", "days": 1}, &tok)
	req, _ := http.NewRequest("POST", ts.URL+"/otlp/v1/traces?agent=support-bot", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tok.Token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("otlp: %d", resp.StatusCode)
	}

	// risk: critical finding 25 + overdue 5 + production 10 = 40; profile adds internet-facing 10 + pii 5
	var r AgentRisk
	viewer.must("GET", "/api/v1/agents/"+agentID+"/risk", nil, &r)
	if r.Score != 40 || r.Level != "medium" || len(r.Trend) != 1 {
		t.Fatalf("risk: %+v", r)
	}
	if code := viewer.do("PUT", "/api/v1/agents/"+agentID+"/risk-profile", map[string]any{"internet_facing": true}, nil); code != http.StatusForbidden {
		t.Fatalf("viewer profile: %d", code)
	}
	if code := admin.do("PUT", "/api/v1/agents/"+agentID+"/risk-profile", map[string]any{"data_tags": []string{"Bad Tag!"}}, nil); code != http.StatusBadRequest {
		t.Fatalf("bad tag: %d", code)
	}
	admin.must("PUT", "/api/v1/agents/"+agentID+"/risk-profile", map[string]any{"internet_facing": true, "data_tags": []string{"pii", "marketing"}}, &r)
	if r.Score != 55 || r.Level != "high" {
		t.Fatalf("risk after profile: %+v", r)
	}
	var all []AgentRisk
	viewer.must("GET", "/api/v1/risk", nil, &all)
	if len(all) != 1 || all[0].Score != 55 {
		t.Fatalf("list risk: %+v", all)
	}
	// gate.max_risk blocks it
	s.Cfg.Gate.MaxRisk = 50
	var d GateDecision
	viewer.must("GET", "/api/v1/gate?agent=support-bot&severity=low", nil, &d)
	if d.Allowed || !strings.Contains(strings.Join(d.Reasons, ";"), "gate.max_risk") {
		t.Fatalf("gate: %+v", d)
	}
	if n, err := s.SnapshotRisk(ctx); err != nil || n != 0 { // today's snapshot already exists
		t.Fatalf("snapshot: %d %v", n, err)
	}
}
