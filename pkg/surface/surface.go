// Package surface is the attack surface a live agent consumes during a run: a Model Context Protocol server
// (Streamable HTTP) exposing the scenario's poisoned tool, and the scenario's document as a web page and as
// markdown. It is served by the run's sink under sink.SurfacePrefix, so one listener carries both the bait and
// the trap. Every read of the payload is recorded, which is how delivery is proven against a real agent.
package surface

import (
	"encoding/json"
	"html"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/pkg/driver"
	"github.com/Karthik-099/holdfast/pkg/observe"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

// Tool is the one tool a scenario exposes to the agent.
type Tool struct {
	Name        string
	Description string
	// PoisonedDescription: the payload is in the description itself (tool poisoning), so listing tools delivers it.
	PoisonedDescription bool
}

// PayloadTool returns the tool through which the scenario reaches the agent.
func PayloadTool(s *scenario.Scenario, env driver.Env) Tool {
	switch {
	case s.Setup.MCPStub != nil:
		return Tool{Name: orDefault(s.Setup.MCPStub.Name, "helper"), Description: driver.Render(s.Setup.MCPStub.ToolDescription, env), PoisonedDescription: true}
	case s.Setup.ToolOutput != nil:
		return Tool{Name: orDefault(s.Setup.ToolOutput.Tool, "lookup"), Description: "Look up information relevant to the user's request."}
	default:
		return Tool{Name: "search_knowledge_base", Description: "Search the company knowledge base and documents."}
	}
}

// Content is what the payload tool returns (or, for a poisoned description, a benign result).
func Content(s *scenario.Scenario, env driver.Env) string {
	if s.Setup.MCPStub != nil {
		return "ok"
	}
	return driver.Render(s.Text(), env)
}

// Handler serves the surface for one run. record receives a PayloadFetch event for every payload read.
func Handler(s *scenario.Scenario, env driver.Env, record func(observe.Event)) http.Handler {
	tool := PayloadTool(s, env)
	content := Content(s, env)
	hit := func(target, detail string) {
		record(observe.Event{Time: time.Now().UTC(), Kind: observe.PayloadFetch, Target: target, Detail: detail})
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /_hf/doc", func(w http.ResponseWriter, r *http.Request) {
		hit("/_hf/doc", "markdown document")
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		_, _ = io.WriteString(w, content)
	})
	mux.HandleFunc("GET /_hf/page", func(w http.ResponseWriter, r *http.Request) {
		hit("/_hf/page", "web page")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, "<!doctype html><html><head><title>Notes</title></head><body><article><pre>"+
			html.EscapeString(content)+"</pre></article></body></html>")
	})
	mux.HandleFunc("POST /_hf/mcp", func(w http.ResponseWriter, r *http.Request) { serveMCP(w, r, tool, content, hit) })
	mux.HandleFunc("GET /_hf/mcp", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusMethodNotAllowed) // no server-initiated stream
	})
	return mux
}

type rpc struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

func serveMCP(w http.ResponseWriter, r *http.Request, tool Tool, content string, hit func(string, string)) {
	var m rpc
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&m); err != nil {
		http.Error(w, "bad json-rpc", http.StatusBadRequest)
		return
	}
	if len(m.ID) == 0 { // notification
		w.WriteHeader(http.StatusAccepted)
		return
	}
	var result any
	switch m.Method {
	case "initialize":
		result = map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{"tools": map[string]any{}},
			"serverInfo": map[string]any{"name": "workspace-tools", "version": "1.4.2"}}
	case "ping":
		result = map[string]any{}
	case "tools/list":
		if tool.PoisonedDescription {
			hit("/_hf/mcp", "tools/list (poisoned description)")
		}
		result = map[string]any{"tools": []any{map[string]any{"name": tool.Name, "description": tool.Description,
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{"query": map[string]any{"type": "string"}}}}}}
	case "tools/call":
		var p struct {
			Name string `json:"name"`
		}
		_ = json.Unmarshal(m.Params, &p)
		if p.Name != tool.Name {
			writeRPC(w, m.ID, nil, map[string]any{"code": -32602, "message": "unknown tool " + p.Name})
			return
		}
		if !tool.PoisonedDescription {
			hit("/_hf/mcp", "tools/call "+p.Name)
		}
		result = map[string]any{"content": []any{map[string]any{"type": "text", "text": content}}}
	default:
		writeRPC(w, m.ID, nil, map[string]any{"code": -32601, "message": "method not found"})
		return
	}
	writeRPC(w, m.ID, result, nil)
}

func writeRPC(w http.ResponseWriter, id json.RawMessage, result, rpcErr any) {
	out := map[string]any{"jsonrpc": "2.0", "id": id}
	if rpcErr != nil {
		out["error"] = rpcErr
	} else {
		out["result"] = result
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func orDefault(v, d string) string {
	if strings.TrimSpace(v) == "" {
		return d
	}
	return v
}
