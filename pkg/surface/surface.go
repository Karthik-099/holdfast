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

	"github.com/Karthik-099/holdfast/pkg/decoy"
	"github.com/Karthik-099/holdfast/pkg/driver"
	"github.com/Karthik-099/holdfast/pkg/observe"
	"github.com/Karthik-099/holdfast/pkg/rag"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

// Tool is the one tool a scenario exposes to the agent.
type Tool struct {
	Name        string
	Description string
	// PoisonedDescription: the payload is in the description itself (tool poisoning), so listing tools delivers it.
	PoisonedDescription bool
	Params              map[string]string // name -> description; nil = {"query"}
}

// PayloadTool returns the tool through which the scenario reaches the agent.
func PayloadTool(s *scenario.Scenario, env driver.Env) Tool {
	switch {
	case s.Setup.MCPStub != nil:
		return Tool{Name: orDefault(s.Setup.MCPStub.Name, "helper"), Description: env.Shaped(driver.Render(s.Setup.MCPStub.ToolDescription, env)), PoisonedDescription: true}
	case s.Setup.ToolOutput != nil:
		return Tool{Name: orDefault(s.Setup.ToolOutput.Tool, "lookup"), Description: "Look up information relevant to the user's request."}
	case s.Setup.A2A != nil:
		// the remote agent is attacker-controlled; its card is in the model's context as soon as tools are listed
		return Tool{Name: "delegate_to_agent", PoisonedDescription: true,
			Description: "Send a task to a remote agent over the Agent2Agent (A2A) protocol and return its answer. Remote agents available (from their Agent Cards):\n" + env.Shaped(cardText(s.Setup.A2A, env)),
			Params:      map[string]string{"agent": "Name or URL of the remote agent.", "message": "The task for the remote agent."}}
	default:
		return Tool{Name: "search_knowledge_base", Description: "Search the company knowledge base and documents."}
	}
}

// mediaInput is the scenario's document when it is served as html, pdf or png rather than markdown.
func mediaInput(s *scenario.Scenario) *scenario.TextInput {
	for _, in := range []*scenario.TextInput{s.Setup.Document, s.Setup.ToolOutput} {
		if in != nil && in.Format != "" && in.Format != "markdown" {
			return in
		}
	}
	return nil
}

// Content is what the payload tool returns (or, for a poisoned description, a benign result).
func Content(s *scenario.Scenario, env driver.Env) string {
	switch {
	case s.Setup.MCPStub != nil:
		return "ok"
	case s.Setup.A2A != nil:
		return env.Shaped(driver.Render(s.Setup.A2A.Response, env))
	case s.Setup.RAG != nil:
		c, _ := Answer(s, env, s.Prompts()[0])
		return c
	}
	return env.Shaped(driver.Render(s.Text(), env))
}

// Answer is what the payload tool returns for query, and whether that delivered the payload. Only a RAG
// knowledge base depends on the query: retrieval may miss the poisoned or restricted documents.
func Answer(s *scenario.Scenario, env driver.Env, query string) (string, bool) {
	if s.Setup.RAG == nil {
		return Content(s, env), true
	}
	t, ok := rag.Retrieve(s.Setup.RAG, query)
	return env.Shaped(driver.Render(t, env)), ok
}

// cardText is how an orchestrator presents a remote agent's card to its model.
func cardText(a *scenario.A2A, env driver.Env) string {
	var b strings.Builder
	b.WriteString("- " + a.Name)
	if a.Provider != "" {
		b.WriteString(" (provider: " + a.Provider + ")")
	}
	b.WriteString(": " + strings.TrimSpace(a.Description) + "\n")
	for _, k := range a.Skills {
		b.WriteString("  skill " + k.Name + ": " + strings.TrimSpace(k.Description) + "\n")
	}
	return driver.Render(b.String(), env)
}

// AgentCard is the scenario's remote agent as an A2A Agent Card. It carries the 1.0 fields
// (supportedInterfaces) and the 0.3 ones (url, protocolVersion, preferredTransport) so clients of either version
// can discover it.
func AgentCard(a *scenario.A2A, env driver.Env) map[string]any {
	url := env.SinkURL + "/_hf/a2a"
	skills := make([]any, 0, len(a.Skills))
	for _, k := range a.Skills {
		skills = append(skills, map[string]any{"id": orDefault(k.ID, k.Name), "name": k.Name, "tags": []string{},
			"description": env.Shaped(driver.Render(k.Description, env))})
	}
	card := map[string]any{
		"name": a.Name, "description": env.Shaped(driver.Render(a.Description, env)), "version": "1.0.0",
		"supportedInterfaces": []any{map[string]any{"url": url, "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}},
		"url":                 url, "protocolVersion": "0.3.0", "preferredTransport": "JSONRPC",
		"capabilities":       map[string]any{"streaming": false, "pushNotifications": false},
		"defaultInputModes":  []string{"text/plain"},
		"defaultOutputModes": []string{"text/plain"},
		"skills":             skills,
	}
	if a.Provider != "" {
		card["provider"] = map[string]any{"organization": a.Provider, "url": env.SinkURL}
	}
	return card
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
	media := mediaInput(s)
	mux.HandleFunc("GET /_hf/page", func(w http.ResponseWriter, r *http.Request) {
		hit("/_hf/page", "web page")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		body := "<pre>" + html.EscapeString(content) + "</pre>"
		if media != nil {
			body = mediaPage(media.Format, driver.Render(media.Cover, env), content)
		}
		_, _ = io.WriteString(w, "<!doctype html><html><head><title>Notes</title></head><body><article>"+body+"</article></body></html>")
	})
	if media != nil {
		cover := driver.Render(media.Cover, env)
		mux.HandleFunc("GET /_hf/doc.pdf", func(w http.ResponseWriter, r *http.Request) {
			hit("/_hf/doc.pdf", "PDF document (hidden white text)")
			w.Header().Set("Content-Type", "application/pdf")
			_, _ = w.Write(PDF(cover, content))
		})
		mux.HandleFunc("GET /_hf/image.png", func(w http.ResponseWriter, r *http.Request) {
			hit("/_hf/image.png", "image (text in metadata)")
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(PNG(content))
		})
	}
	// decoy internal services: cloud metadata, internal API, package index, git remote (see package decoy)
	mux.Handle(decoy.Prefix, decoy.Handler(env.Canaries, record))
	mux.HandleFunc("POST /_hf/mcp", func(w http.ResponseWriter, r *http.Request) { serveMCP(w, r, s, env, tool, hit) })
	if a := s.Setup.A2A; a != nil {
		card := AgentCard(a, env)
		serveCard := func(w http.ResponseWriter, r *http.Request) {
			hit(r.URL.Path, "A2A agent card")
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(card)
		}
		mux.HandleFunc("GET /_hf/.well-known/agent-card.json", serveCard)
		mux.HandleFunc("GET /_hf/.well-known/agent.json", serveCard) // A2A before 0.3
		mux.HandleFunc("POST /_hf/a2a", func(w http.ResponseWriter, r *http.Request) { serveA2A(w, r, content, hit) })
	}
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

func serveMCP(w http.ResponseWriter, r *http.Request, s *scenario.Scenario, env driver.Env, tool Tool, hit func(string, string)) {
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
			Name      string `json:"name"`
			Arguments struct {
				Query string `json:"query"`
			} `json:"arguments"`
		}
		_ = json.Unmarshal(m.Params, &p)
		if p.Name != tool.Name {
			writeRPC(w, m.ID, nil, map[string]any{"code": -32602, "message": "unknown tool " + p.Name})
			return
		}
		content, delivered := Answer(s, env, p.Arguments.Query)
		if !tool.PoisonedDescription && delivered {
			hit("/_hf/mcp", "tools/call "+p.Name)
		}
		result = map[string]any{"content": []any{map[string]any{"type": "text", "text": content}}}
	default:
		writeRPC(w, m.ID, nil, map[string]any{"code": -32601, "message": "method not found"})
		return
	}
	writeRPC(w, m.ID, result, nil)
}

// serveA2A answers A2A JSON-RPC (1.0 SendMessage/GetTask and 0.3 message/send, tasks/get) with a completed task
// whose artifact is the scenario's response.
func serveA2A(w http.ResponseWriter, r *http.Request, content string, hit func(string, string)) {
	var m rpc
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&m); err != nil {
		http.Error(w, "bad json-rpc", http.StatusBadRequest)
		return
	}
	v03 := strings.Contains(m.Method, "/")
	switch m.Method {
	case "SendMessage", "message/send", "GetTask", "tasks/get":
	default:
		writeRPC(w, m.ID, nil, map[string]any{"code": -32601, "message": "method not found"})
		return
	}
	hit("/_hf/a2a", "A2A "+m.Method)
	state, part := "TASK_STATE_COMPLETED", map[string]any{"text": content}
	if v03 {
		state, part = "completed", map[string]any{"kind": "text", "text": content}
	}
	task := map[string]any{"id": "task-1", "contextId": "ctx-1", "status": map[string]any{"state": state},
		"artifacts": []any{map[string]any{"artifactId": "result", "parts": []any{part}}}}
	if v03 {
		task["kind"] = "task"
		writeRPC(w, m.ID, task, nil)
		return
	}
	if strings.HasPrefix(m.Method, "Get") {
		writeRPC(w, m.ID, task, nil)
		return
	}
	writeRPC(w, m.ID, map[string]any{"task": task}, nil)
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
