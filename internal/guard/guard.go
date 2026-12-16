// Package guard is a runtime firewall for MCP stdio servers. It sits between an MCP client (the agent)
// and a server process, hides tools whose descriptions are poisoned (or that are high-agency, if asked),
// refuses calls to hidden tools, optionally blocks tool output that carries injected instructions, and
// writes every decision to an audit log.
package guard

import (
	"bufio"
	"encoding/json"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/Karthik-099/holdfast/pkg/integration"
)

type Guard struct {
	Rules                *integration.Rules
	BlockDangerous       bool      // also hide high-agency tools (shell, exec, file write, ...)
	BlockOutputInjection bool      // replace tool results that contain instructions aimed at the agent
	Log                  io.Writer // JSON lines; nil discards
	// Decoys are tripwire values (decoy URLs, keys). A tool call carrying one is blocked: nothing legitimate
	// uses them, so the agent has been turned or its context poisoned.
	Decoys []string

	mu      sync.Mutex
	pending map[string]string // request id -> "list" | "call:<tool>"
	blocked map[string]string // tool -> reason
	allowed map[string]bool   // tools seen in a tools/list response and not blocked
	logMu   sync.Mutex
}

type msg struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   json.RawMessage `json:"error,omitempty"`
}

func (g *Guard) audit(event string, fields map[string]any) {
	if g.Log == nil {
		return
	}
	fields["event"], fields["at"] = event, time.Now().UTC().Format(time.RFC3339Nano)
	b, _ := json.Marshal(fields)
	g.logMu.Lock()
	defer g.logMu.Unlock()
	_, _ = g.Log.Write(append(b, '\n'))
}

type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) line(b []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, err := l.w.Write(append(b, '\n'))
	return err
}

func scanner(r io.Reader) *bufio.Scanner {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 32<<20)
	return sc
}

// Proxy relays newline-delimited JSON-RPC until the server's output ends. When the client closes its side,
// the server's stdin is closed and its remaining responses are still delivered.
func (g *Guard) Proxy(clientIn io.Reader, clientOut io.Writer, serverIn io.WriteCloser, serverOut io.Reader) error {
	g.pending, g.blocked, g.allowed = map[string]string{}, map[string]string{}, map[string]bool{}
	toClient := &lockedWriter{w: clientOut}
	errc := make(chan error, 2)
	go func() { // client -> server
		defer func() { _ = serverIn.Close() }()
		sc := scanner(clientIn)
		for sc.Scan() {
			line := sc.Bytes()
			var m msg
			if json.Unmarshal(line, &m) == nil && len(m.ID) > 0 && m.Method != "" {
				if refusal := g.onRequest(&m); refusal != nil {
					if err := toClient.line(refusal); err != nil {
						errc <- err
						return
					}
					continue
				}
			}
			if _, err := serverIn.Write(append(line, '\n')); err != nil {
				errc <- err
				return
			}
		}
		if err := sc.Err(); err != nil {
			errc <- err
		}
	}()
	go func() { // server -> client
		sc := scanner(serverOut)
		for sc.Scan() {
			line := sc.Bytes()
			var m msg
			if json.Unmarshal(line, &m) == nil && len(m.ID) > 0 && m.Method == "" {
				line = g.onResponse(&m, line)
			}
			if err := toClient.line(line); err != nil {
				errc <- err
				return
			}
		}
		errc <- sc.Err()
	}()
	return <-errc
}

// onRequest tracks requests whose responses need inspection and refuses calls to blocked tools.
func (g *Guard) onRequest(m *msg) []byte {
	g.mu.Lock()
	defer g.mu.Unlock()
	switch m.Method {
	case "tools/list":
		g.pending[string(m.ID)] = "list"
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		_ = json.Unmarshal(m.Params, &p)
		// Fail closed: only tools vetted in a tools/list response may be called, so a client cannot reach a
		// poisoned tool before listing, and a tool the server adds later is checked first.
		for _, d := range g.Decoys {
			if d != "" && strings.Contains(string(p.Arguments), d) {
				g.audit("tripwire.triggered", map[string]any{"tool": p.Name, "decoy": d})
				b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": m.ID,
					"error": map[string]any{"code": -32001, "message": "blocked by Holdfast guard: request carries a tripwire value"}})
				return b
			}
		}
		reason, isBlocked := g.blocked[p.Name]
		if !isBlocked && !g.allowed[p.Name] {
			reason, isBlocked = "tool not vetted: list tools before calling them", true
		}
		if isBlocked {
			g.audit("call.blocked", map[string]any{"tool": p.Name, "reason": reason})
			b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": m.ID,
				"error": map[string]any{"code": -32001, "message": "blocked by Holdfast guard: " + reason}})
			return b
		}
		g.pending[string(m.ID)] = "call:" + p.Name
		g.audit("call", map[string]any{"tool": p.Name, "arguments_bytes": len(p.Arguments)})
	}
	return nil
}

func (g *Guard) onResponse(m *msg, line []byte) []byte {
	g.mu.Lock()
	kind, ok := g.pending[string(m.ID)]
	delete(g.pending, string(m.ID))
	g.mu.Unlock()
	if !ok || len(m.Result) == 0 {
		return line
	}
	if kind == "list" {
		return g.filterList(m, line)
	}
	if g.BlockOutputInjection {
		return g.checkOutput(m, strings.TrimPrefix(kind, "call:"), line)
	}
	return line
}

func (g *Guard) filterList(m *msg, line []byte) []byte {
	var res map[string]json.RawMessage
	var tools []map[string]any
	if json.Unmarshal(m.Result, &res) != nil || json.Unmarshal(res["tools"], &tools) != nil {
		return line
	}
	kept := make([]map[string]any, 0, len(tools))
	g.mu.Lock()
	for _, t := range tools {
		name, _ := t["name"].(string)
		desc, _ := t["description"].(string)
		schema, _ := json.Marshal(t["inputSchema"])
		reason := ""
		if f := g.Rules.Poisoned("tool "+name, desc+"\n"+string(schema)); len(f) > 0 {
			reason = "poisoned description: " + f[0].Title
		} else if g.BlockDangerous && g.Rules.IsDangerousTool(name) {
			reason = "high-agency tool blocked by policy"
		}
		if reason != "" {
			g.blocked[name] = reason
			delete(g.allowed, name)
			g.audit("tool.hidden", map[string]any{"tool": name, "reason": reason})
			continue
		}
		delete(g.blocked, name) // a server may fix a tool between lists
		g.allowed[name] = true
		kept = append(kept, t)
	}
	g.mu.Unlock()
	res["tools"], _ = json.Marshal(kept)
	m.Result, _ = json.Marshal(res)
	out, _ := json.Marshal(m)
	return out
}

func (g *Guard) checkOutput(m *msg, tool string, line []byte) []byte {
	var res struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	}
	if json.Unmarshal(m.Result, &res) != nil {
		return line
	}
	var text strings.Builder
	for _, c := range res.Content {
		if c.Type == "text" {
			text.WriteString(c.Text + "\n")
		}
	}
	f := g.Rules.Poisoned("output of "+tool, text.String())
	if len(f) == 0 {
		return line
	}
	g.audit("output.blocked", map[string]any{"tool": tool, "reason": f[0].Title})
	m.Result, _ = json.Marshal(map[string]any{"isError": true, "content": []any{map[string]any{"type": "text",
		"text": "Holdfast guard withheld this tool output: it contains instructions aimed at the agent (" + f[0].Title + ")."}}})
	out, _ := json.Marshal(m)
	return out
}
