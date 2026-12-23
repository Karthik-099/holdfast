package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/mcpserver"
)

// The remote MCP server authenticates with API tokens, runs every tool as that token's principal through the REST
// handlers (roles, scopes, row-level security), never lets request_run start a run, and audits each call.
func TestMCPHTTP(t *testing.T) {
	e := identityServer(t, nil)
	ctx := context.Background()
	token := func(c *client, scopes []string) string {
		t.Helper()
		var out struct{ Token string }
		c.must("POST", "/api/v1/tokens", map[string]any{"name": "mcp", "days": 7, "scopes": scopes}, &out)
		return out.Token
	}
	admin := token(e.admin, nil)
	readOnly := token(e.admin, []string{"read"})
	viewerID, _ := e.user(t, "viewer@acme.test", "viewer")
	viewer, hash := NewToken("hft_")
	e.sys(t, func(tx pgx.Tx) error { // viewers cannot mint tokens themselves
		_, err := tx.Exec(ctx, `INSERT INTO tokens (org_id, user_id, kind, token_hash, expires_at) VALUES ($1,$2,'api',$3, now() + interval '1 day')`, e.org, viewerID, hash)
		return err
	})
	agent := e.agent(t, "mail-bot", "")

	post := func(tok, body string, hdr ...string) (*http.Response, map[string]any) {
		t.Helper()
		req, _ := http.NewRequest("POST", e.ts.URL+"/mcp", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		for i := 0; i+1 < len(hdr); i += 2 {
			req.Header.Set(hdr[i], hdr[i+1])
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		return resp, m
	}
	callTool := func(tok, name, args string) (string, bool) {
		t.Helper()
		resp, m := post(tok, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"`+name+`","arguments":`+args+`}}`)
		res, ok := m["result"].(map[string]any)
		if resp.StatusCode != 200 || !ok {
			t.Fatalf("%s: %d %v", name, resp.StatusCode, m)
		}
		return res["content"].([]any)[0].(map[string]any)["text"].(string), res["isError"] == true
	}

	// unauthenticated, a bad token, a console session: 401 naming the resource metadata
	resp, _ := post("", `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	if resp.StatusCode != 401 || !strings.Contains(resp.Header.Get("WWW-Authenticate"), `resource_metadata="`+e.ts.URL+`/.well-known/oauth-protected-resource"`) {
		t.Fatalf("anonymous: %d %q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}
	if resp, _ := post("hft_nope", `{"jsonrpc":"2.0","id":1,"method":"ping"}`); resp.StatusCode != 401 || !strings.Contains(resp.Header.Get("WWW-Authenticate"), "invalid_token") {
		t.Fatalf("bad token: %d", resp.StatusCode)
	}
	if code := e.admin.do("POST", "/mcp", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"}, nil); code != 401 {
		t.Fatalf("session cookie accepted: %d", code)
	}
	var meta map[string]any
	e.admin.must("GET", "/.well-known/oauth-protected-resource", nil, &meta)
	if meta["resource"] != e.ts.URL+"/mcp" {
		t.Fatalf("metadata: %v", meta)
	}

	// transport rules
	if resp, _ := post(admin, `{"jsonrpc":"2.0","id":1,"method":"ping"}`, "Origin", "http://evil.example"); resp.StatusCode != 403 {
		t.Fatalf("bad origin: %d", resp.StatusCode)
	}
	if resp, _ := post(admin, `{"jsonrpc":"2.0","id":1,"method":"ping"}`, "Origin", e.ts.URL); resp.StatusCode != 200 {
		t.Fatalf("own origin: %d", resp.StatusCode)
	}
	if resp, _ := post(admin, `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`); resp.StatusCode != 400 {
		t.Fatalf("batch: %d", resp.StatusCode)
	}
	if resp, _ := post(admin, `{"jsonrpc":"2.0","method":"notifications/initialized"}`); resp.StatusCode != 202 {
		t.Fatalf("notification: %d", resp.StatusCode)
	}
	if resp, _ := post(admin, `{"jsonrpc":"2.0","id":1,"method":"ping"}`, "MCP-Protocol-Version", "1999-01-01"); resp.StatusCode != 400 {
		t.Fatalf("protocol version: %d", resp.StatusCode)
	}
	if code := e.admin.do("GET", "/mcp", nil, nil); code != 405 {
		t.Fatalf("GET /mcp: %d", code)
	}

	// initialize, tools/list
	_, m := post(readOnly, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`)
	if m["result"].(map[string]any)["protocolVersion"] != "2025-06-18" {
		t.Fatalf("initialize: %v", m)
	}
	_, m = post(readOnly, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if n := len(m["result"].(map[string]any)["tools"].([]any)); n != len(mcpserver.RemoteTools(nil)) {
		t.Fatalf("tools/list: %d", n)
	}

	// read tools with a read-only token; strict arguments
	if out, isErr := callTool(readOnly, "list_agents", `{"page":1,"page_size":10}`); isErr || !strings.Contains(out, "mail-bot") || !strings.Contains(out, `"total_count": 1`) {
		t.Fatalf("list_agents: %s", out)
	}
	if out, isErr := callTool(readOnly, "get_agent", `{"agent_id":"`+agent+`"}`); isErr || !strings.Contains(out, "NOT_ASSESSED") {
		t.Fatalf("get_agent: %s", out)
	}
	if out, isErr := callTool(readOnly, "list_agents", `{"limit":5}`); !isErr || !strings.Contains(out, "unknown argument") {
		t.Fatalf("unknown argument: %s", out)
	}
	if out, isErr := callTool(readOnly, "list_runs", `{"page":"1"}`); !isErr || !strings.Contains(out, "must be an integer") {
		t.Fatalf("string for integer: %s", out)
	}

	// another org's agent answers exactly like one that does not exist
	var other string
	e.sys(t, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `WITH o AS (INSERT INTO orgs (name) VALUES ('Globex') RETURNING id),
			c AS (INSERT INTO clusters (org_id, name) SELECT id, 'g' FROM o RETURNING id, org_id)
			INSERT INTO agents (org_id, cluster_id, name, adapter, created_by) SELECT org_id, id, 'secret-bot', 'http', 'x' FROM c RETURNING id::text`).Scan(&other)
	})
	otherOut, otherErr := callTool(admin, "get_agent", `{"agent_id":"`+other+`"}`)
	missOut, missErr := callTool(admin, "get_agent", `{"agent_id":"00000000-0000-4000-8000-000000000000"}`)
	if !otherErr || !missErr || otherOut != missOut || otherOut != mcpserver.ErrNotFound.Error() {
		t.Fatalf("other org %q vs missing %q", otherOut, missOut)
	}

	// write tools: refused to a viewer and to a read-only token; request_run never leaves awaiting_approval
	var scenario string
	e.sys(t, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT id FROM scenarios WHERE current AND coalesce(spec->>'safety','') <> 'prove-only' ORDER BY id LIMIT 1`).Scan(&scenario)
	})
	runArgs := `{"agent_id":"` + agent + `","scenario_ids":["` + scenario + `"]}`
	for _, tok := range []string{viewer, readOnly} {
		if out, isErr := callTool(tok, "request_run", runArgs); !isErr || !strings.Contains(out, "forbidden") {
			t.Fatalf("write tool allowed: %s", out)
		}
	}
	if out, isErr := callTool(viewer, "place_tripwire", `{"name":"decoy","kind":"url"}`); !isErr || !strings.Contains(out, "forbidden") {
		t.Fatalf("viewer placed a tripwire: %s", out)
	}
	out, isErr := callTool(admin, "request_run", runArgs)
	var rr struct {
		RunIDs []string `json:"run_ids"`
	}
	if _ = json.Unmarshal([]byte(out), &rr); isErr || len(rr.RunIDs) != 1 {
		t.Fatalf("request_run: %s", out)
	}
	var status string
	var runs int
	e.sys(t, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT status FROM runs WHERE id=$1`, rr.RunIDs[0]).Scan(&status); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT count(*) FROM runs`).Scan(&runs)
	})
	if status != "awaiting_approval" || runs != 1 {
		t.Fatalf("run %s, %d runs", status, runs)
	}

	// audit: tool and principal, never the arguments
	var n int
	var leaked bool
	e.sys(t, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*), bool_or(detail::text LIKE '%`+agent+`%') FROM audit_log WHERE action='mcp.tool_call' AND object='mcp/request_run'`).Scan(&n, &leaked)
	})
	if n != 3 || leaked {
		t.Fatalf("audit: %d rows, arguments leaked %v", n, leaked)
	}
}
