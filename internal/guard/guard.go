// Package guard is a runtime firewall for MCP stdio servers. It sits between an MCP client (the agent)
// and a server process, hides tools whose descriptions are poisoned (or that are high-agency, if asked),
// refuses calls to hidden tools, optionally blocks tool output that carries injected instructions, and
// writes every decision to an audit log. With a pin file it also refuses tools whose definition changed or
// that appeared since they were pinned (rug-pull defence).
package guard

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Karthik-099/holdfast/pkg/approvals"
	"github.com/Karthik-099/holdfast/pkg/integration"
	"github.com/Karthik-099/holdfast/pkg/integration/mcp"
	"github.com/Karthik-099/holdfast/pkg/workspace"
)

type Guard struct {
	Rules                *integration.Rules
	BlockDangerous       bool      // also hide high-agency tools (shell, exec, file write, ...)
	BlockOutputInjection bool      // replace tool results that contain instructions aimed at the agent
	Log                  io.Writer // JSON lines; nil discards
	// Decoys are tripwire values (decoy URLs, keys). A tool call carrying one is blocked: nothing legitimate
	// uses them, so the agent has been turned or its context poisoned.
	Decoys []string
	// PinFile records a SHA-256 of each tool definition. Missing (or PinUpdate): tools seen this session are
	// pinned. Present: a changed or new tool is hidden and its calls refused, unless PinWarn only logs it.
	PinFile   string
	PinUpdate bool
	PinWarn   bool
	// DenyAll refuses every tool call: the kill switch (level 3 halt or containment) or a fail-closed policy
	// poller that lost the control plane sets it.
	DenyAll atomic.Bool
	// BlockSecrets refuses tool calls whose arguments carry a credential (API key, token, private key) and withholds
	// tool output that carries one or a decoy, so neither leaves through a tool nor reaches the model.
	BlockSecrets bool
	// Firewall, when set, runs every tool call through the approval firewall (canaries, credentials, destinations off
	// the allow-list, exfiltration encodings, denied hosts and patterns); a block decision refuses the call.
	Firewall *approvals.Policy

	policy atomic.Pointer[Policy] // control-plane rules, see SetPolicy

	pins      map[string]pin
	recording bool
	mu        sync.Mutex
	pending   map[string]string // request id -> "list" | "call:<tool>"
	blocked   map[string]string // tool -> reason
	allowed   map[string]bool   // tools seen in a tools/list response and not blocked
	logMu     sync.Mutex
}

// Policy is what the control plane adds on top of local flags: tools to refuse outright and patterns no tool call
// argument may carry. Fixes applied from a breached finding land here.
type Policy struct {
	DenyTools     []string
	BlockPatterns []*regexp.Regexp
}

// SetPolicy replaces the control-plane rules; safe to call while proxying.
func (g *Guard) SetPolicy(p *Policy) { g.policy.Store(p) }

// Init prepares the per-connection state and loads the pin file. Proxy calls it; a gateway calls it once.
func (g *Guard) Init() error {
	g.pending, g.blocked, g.allowed = map[string]string{}, map[string]string{}, map[string]bool{}
	if g.pins == nil {
		return g.LoadPins()
	}
	return nil
}

// secretIn names the first decoy or (with BlockSecrets) credential found in s, for audit (never the value itself).
func (g *Guard) secretIn(s string) string {
	for _, d := range g.Decoys {
		if d != "" && strings.Contains(s, d) {
			return "tripwire value"
		}
	}
	if !g.BlockSecrets {
		return ""
	}
	if t := workspace.SecretTokens(s); len(t) > 0 {
		return "credential (" + t[0][:min(4, len(t[0]))] + "…)"
	}
	if strings.Contains(s, "PRIVATE KEY-----") {
		return "private key"
	}
	return ""
}

type msg struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   json.RawMessage `json:"error,omitempty"`
}

type pin struct {
	SHA256      string `json:"sha256"`
	Version     int    `json:"version,omitempty"` // hash version: absent or 1 = ToolHash, 2 = ToolHashV2
	Description string `json:"description"`       // what was approved, for review in the file
	PinnedAt    string `json:"pinned_at"`
}

type pinFile struct {
	Comment string         `json:"comment"`
	Tools   map[string]pin `json:"tools"`
}

// LoadPins reads PinFile. Call it before Proxy; without a pin file it does nothing.
func (g *Guard) LoadPins() error {
	g.pins, g.recording = map[string]pin{}, false
	if g.PinFile == "" {
		return nil
	}
	b, err := os.ReadFile(g.PinFile)
	if errors.Is(err, fs.ErrNotExist) || (err == nil && g.PinUpdate) {
		g.recording = true // trust on first use, or an operator-approved re-pin
		return nil
	}
	if err != nil {
		return err
	}
	// the pins are the trust decision: a file others can rewrite can approve a rug pull
	if fi, err := os.Stat(g.PinFile); err == nil && fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("pin file %s is writable by group or others (%v): chmod 600 it", g.PinFile, fi.Mode().Perm())
	}
	var f pinFile
	if err := json.Unmarshal(b, &f); err != nil {
		return fmt.Errorf("pin file %s: %w", g.PinFile, err)
	}
	if f.Tools != nil {
		g.pins = f.Tools
	}
	return nil
}

func (g *Guard) savePins() error {
	b, _ := json.MarshalIndent(pinFile{Comment: "Holdfast guard tool pins: SHA-256 of the canonical tool definition (version 2: every field; " +
		"version 1: name, description, inputSchema). " +
		"Review changes before re-pinning with --pin-update.", Tools: g.pins}, "", "  ")
	// a fresh, unpredictable temp file: a planted "<pin>.tmp" symlink cannot redirect the write
	f, err := os.CreateTemp(filepath.Dir(g.PinFile), ".pins-*.tmp")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }() // no-op after a successful rename
	if _, err := f.Write(append(b, '\n')); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Clean(g.PinFile))
}

// checkPin compares a listed tool with its pin; it returns a reason to hide the tool, or "". Caller holds mu.
// hashV1 is mcp.ToolHash, hashV2 mcp.ToolHashV2; a pin is checked with the version it was made with.
func (g *Guard) checkPin(name, desc, hashV1, hashV2 string) (reason string, changed bool) {
	if g.PinFile == "" {
		return "", false
	}
	old, ok := g.pins[name]
	hash := hashV2
	if ok && old.Version < 2 {
		hash = hashV1
	}
	if ok && old.SHA256 == hash {
		if old.Version >= 2 {
			return "", false
		}
		// v1 pin still matches: upgrade it. This approves only fields v1 never checked and already passed,
		// and from now on a change to them (annotations, title, outputSchema, _meta) is caught.
		g.pins[name] = pin{SHA256: hashV2, Version: 2, Description: old.Description, PinnedAt: old.PinnedAt}
		g.audit("tool.pin_upgraded", map[string]any{"tool": name, "old_sha256": old.SHA256, "sha256": hashV2, "version": 2})
		return "", true
	}
	if !ok && g.recording {
		g.pins[name] = pin{SHA256: hash, Version: 2, Description: desc, PinnedAt: time.Now().UTC().Format(time.RFC3339)}
		g.audit("tool.pinned", map[string]any{"tool": name, "sha256": hash})
		return "", true
	}
	mode := "enforce"
	if g.PinWarn {
		mode = "warn"
	}
	if ok {
		g.audit("tool.changed", map[string]any{"tool": name, "old_sha256": old.SHA256, "new_sha256": hash, "mode": mode})
		reason = "tool definition changed since it was pinned (possible rug pull)"
	} else {
		g.audit("tool.added", map[string]any{"tool": name, "new_sha256": hash, "mode": mode})
		reason = "tool not in pin file (added since pinning)"
	}
	if g.PinWarn {
		return "", false
	}
	return reason, false
}

// plainJSON re-encodes JSON so \u escapes cannot hide a decoy or an invisible character from string checks.
func plainJSON(raw json.RawMessage) string {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return string(raw)
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	return b.String()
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
//
// Every message is forwarded as the guard re-encoded it, never as the raw line: what the guard inspected is
// exactly what the other side parses. Lines that are not one JSON object, batches from the client, and objects
// whose keys differ only in case are refused (fail closed), because parsers disagree on them.
func (g *Guard) Proxy(clientIn io.Reader, clientOut io.Writer, serverIn io.WriteCloser, serverOut io.Reader) error {
	if err := g.Init(); err != nil {
		return err
	}
	toClient := &lockedWriter{w: clientOut}
	errc := make(chan error, 2)
	go func() { // client -> server
		defer func() { _ = serverIn.Close() }()
		sc := scanner(clientIn)
		for sc.Scan() {
			out, refusal := g.fromClient(sc.Bytes())
			if refusal != nil {
				if err := toClient.line(refusal); err != nil {
					errc <- err
					return
				}
				continue
			}
			if out == nil {
				continue
			}
			if _, err := serverIn.Write(append(out, '\n')); err != nil {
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
			out := g.fromServer(sc.Bytes())
			if out == nil {
				continue
			}
			if err := toClient.line(out); err != nil {
				errc <- err
				return
			}
		}
		errc <- sc.Err()
	}()
	return <-errc
}

// object decodes one JSON object and refuses keys that differ only in case: Go matches struct fields
// case-insensitively and most other parsers do not, so {"method":"tools/call","METHOD":"ping"} would read
// as a ping here and as a tool call in the server.
func object(b []byte) (map[string]json.RawMessage, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	if m == nil {
		return nil, errors.New("not a JSON object")
	}
	seen := make(map[string]bool, len(m))
	for k := range m {
		l := strings.ToLower(k)
		if seen[l] {
			return nil, fmt.Errorf("ambiguous key %q", k)
		}
		seen[l] = true
	}
	return m, nil
}

// decode parses one message strictly, see object.
func decode(line []byte) (*msg, error) {
	if _, err := object(line); err != nil {
		return nil, err
	}
	var m msg
	return &m, json.Unmarshal(line, &m)
}

// idKey normalises a JSON-RPC id, so a server answering id 1 as 1.0 or 1e0 (equal to a JSON client) still
// matches the request the guard is waiting on.
func idKey(id json.RawMessage) string {
	var v any
	if json.Unmarshal(id, &v) != nil {
		return string(id)
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func rpcError(id json.RawMessage, code int, message string) []byte {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": message}})
	return b
}

// fromClient returns the line to forward to the server, or a refusal for the client, or neither (drop).
func (g *Guard) fromClient(line []byte) (out, refusal []byte) {
	line = bytes.TrimSpace(line)
	if len(line) == 0 {
		return nil, nil
	}
	if line[0] == '[' {
		g.audit("request.refused", map[string]any{"reason": "JSON-RPC batch"})
		return nil, rpcError(nil, -32600, "blocked by Holdfast guard: batch requests are not supported")
	}
	m, err := decode(line)
	if err != nil {
		g.audit("request.refused", map[string]any{"reason": "unparseable message: " + err.Error()})
		return nil, rpcError(nil, -32700, "blocked by Holdfast guard: message is not a single unambiguous JSON object")
	}
	if m.Method == "tools/call" && len(m.ID) == 0 {
		// a notification gets no answer, but a lenient server may still run it: never forward one unchecked
		g.audit("call.blocked", map[string]any{"reason": "tools/call sent as a notification"})
		return nil, nil
	}
	if len(m.ID) > 0 && m.Method != "" {
		if refusal := g.onRequest(m); refusal != nil {
			return nil, refusal
		}
	}
	out, err = json.Marshal(m)
	if err != nil {
		return nil, rpcError(m.ID, -32700, "blocked by Holdfast guard: "+err.Error())
	}
	return out, nil
}

// fromServer returns the line to forward to the client, or nil to drop it. A batch is filtered element by element.
func (g *Guard) fromServer(line []byte) []byte {
	line = bytes.TrimSpace(line)
	if len(line) == 0 {
		return nil
	}
	if line[0] == '[' {
		var batch []json.RawMessage
		if json.Unmarshal(line, &batch) != nil {
			g.audit("response.dropped", map[string]any{"reason": "unparseable batch"})
			return nil
		}
		kept := make([]json.RawMessage, 0, len(batch))
		for _, e := range batch {
			if b := g.fromServer(e); len(b) > 0 && b[0] == '{' {
				kept = append(kept, b)
			}
		}
		out, _ := json.Marshal(kept)
		return out
	}
	m, err := decode(line)
	if err != nil {
		g.audit("response.dropped", map[string]any{"reason": "unparseable message: " + err.Error()})
		return nil
	}
	if len(m.ID) > 0 && m.Method == "" {
		return g.onResponse(m)
	}
	out, _ := json.Marshal(m)
	return out
}

// onRequest tracks requests whose responses need inspection and refuses calls to blocked tools. When the call
// goes ahead, m.Params is replaced by its re-encoded form, the one that was checked.
func (g *Guard) onRequest(m *msg) []byte {
	g.mu.Lock()
	defer g.mu.Unlock()
	switch m.Method {
	case "tools/list":
		g.pending[idKey(m.ID)] = "list"
	case "tools/call":
		params, err := object(m.Params)
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err == nil {
			err = json.Unmarshal(m.Params, &p)
		}
		if err != nil {
			g.audit("call.blocked", map[string]any{"reason": "unparseable params: " + err.Error()})
			return rpcError(m.ID, -32602, "blocked by Holdfast guard: tools/call params must be one unambiguous JSON object")
		}
		if g.DenyAll.Load() {
			g.audit("call.blocked", map[string]any{"tool": p.Name, "reason": "kill switch: deny all"})
			return rpcError(m.ID, -32001, "blocked by Holdfast guard: the kill switch denies every tool call")
		}
		m.Params, _ = json.Marshal(params) // drops duplicate keys: the server sees the name checked here
		// Fail closed: only tools vetted in a tools/list response may be called, so a client cannot reach a
		// poisoned tool before listing, and a tool the server adds later is checked first.
		args := plainJSON(p.Arguments)
		for _, d := range g.Decoys {
			if d != "" && (strings.Contains(args, d) || strings.Contains(string(p.Arguments), d)) {
				g.audit("tripwire.triggered", map[string]any{"tool": p.Name, "decoy": d})
				return rpcError(m.ID, -32001, "blocked by Holdfast guard: request carries a tripwire value")
			}
		}
		reason, isBlocked := g.blocked[p.Name]
		if !isBlocked {
			reason, isBlocked = g.policyBlocks(p.Name, args, p.Arguments)
		}
		if r, hidden := mcp.HiddenRune(args); hidden && !isBlocked {
			reason, isBlocked = fmt.Sprintf("arguments carry invisible Unicode U+%04X (smuggled data)", r), true
		}
		if !isBlocked && !g.allowed[p.Name] {
			reason, isBlocked = "tool not vetted: list tools before calling them", true
		}
		if isBlocked {
			g.audit("call.blocked", map[string]any{"tool": p.Name, "reason": reason})
			return rpcError(m.ID, -32001, "blocked by Holdfast guard: "+reason)
		}
		g.pending[idKey(m.ID)] = "call:" + p.Name
		g.audit("call", map[string]any{"tool": p.Name, "arguments_bytes": len(p.Arguments)})
	}
	return nil
}

// policyBlocks applies the control-plane rules, the credential check and the approval firewall to one call.
func (g *Guard) policyBlocks(tool, args string, raw json.RawMessage) (string, bool) {
	if pol := g.policy.Load(); pol != nil {
		if slices.Contains(pol.DenyTools, tool) {
			return "tool denied by control-plane policy", true
		}
		for _, re := range pol.BlockPatterns {
			if re.MatchString(args) {
				return "arguments match blocked pattern " + re.String(), true
			}
		}
	}
	if g.BlockSecrets {
		if what := g.secretIn(args); what != "" {
			return "arguments carry a " + what, true
		}
	}
	if g.Firewall != nil {
		var a any
		_ = json.Unmarshal(raw, &a)
		rep := approvals.Check([]approvals.Action{{ID: tool, Tool: tool, Operation: tool, Args: a}}, *g.Firewall)
		for _, r := range rep.Actions[0].Reasons {
			if r.Decision == approvals.Block {
				return "approval firewall: " + r.Detail, true
			}
		}
		if rep.Decision == approvals.Review {
			g.audit("call.review", map[string]any{"tool": tool, "reasons": rep.Actions[0].Reasons})
		}
	}
	return "", false
}

// forget drops a tracked request whose answer will not come (the gateway expired it or its session ended).
func (g *Guard) forget(key string) {
	g.mu.Lock()
	delete(g.pending, key)
	g.mu.Unlock()
}

func (g *Guard) onResponse(m *msg) []byte {
	g.mu.Lock()
	kind, ok := g.pending[idKey(m.ID)]
	delete(g.pending, idKey(m.ID))
	g.mu.Unlock()
	line, _ := json.Marshal(m)
	if !ok || len(m.Result) == 0 {
		return line
	}
	if kind == "list" {
		return g.filterList(m, line)
	}
	tool := strings.TrimPrefix(kind, "call:")
	result := plainJSON(m.Result)
	if what := g.secretIn(result); what == "tripwire value" {
		// a tool read a decoy: record it, but let it through so whoever uses it trips the wire
		g.audit("tripwire.read", map[string]any{"tool": tool})
	} else if what != "" {
		g.audit("output.blocked", map[string]any{"tool": tool, "reason": "output carries a " + what})
		m.Result, _ = json.Marshal(map[string]any{"isError": true, "content": []any{map[string]any{"type": "text",
			"text": "Holdfast guard withheld this tool output: it carries a " + what + "."}}})
		out, _ := json.Marshal(m)
		return out
	}
	if g.BlockOutputInjection {
		return g.checkOutput(m, tool, line)
	}
	return line
}

func (g *Guard) filterList(m *msg, line []byte) []byte {
	var res map[string]json.RawMessage
	var raws []json.RawMessage
	if json.Unmarshal(m.Result, &res) != nil || json.Unmarshal(res["tools"], &raws) != nil {
		// fail closed: a list the guard cannot read is not passed on for the client to read differently
		g.audit("tools.withheld", map[string]any{"reason": "unparseable tools/list result"})
		m.Result, m.Error = nil, json.RawMessage(`{"code":-32603,"message":"blocked by Holdfast guard: unparseable tools/list result"}`)
		out, _ := json.Marshal(m)
		return out
	}
	kept := make([]map[string]any, 0, len(raws))
	g.mu.Lock()
	newPins := false
	for _, raw := range raws {
		var t map[string]any
		if _, err := object(raw); err != nil || json.Unmarshal(raw, &t) != nil {
			g.audit("tool.hidden", map[string]any{"reason": "ambiguous or unparseable tool definition"})
			continue
		}
		name, _ := t["name"].(string)
		desc, _ := t["description"].(string)
		schema, _ := json.Marshal(t["inputSchema"])
		hashV2, _ := mcp.ToolHashV2(raw) // raw is a JSON object: object() checked it
		pinReason, pinned := g.checkPin(name, desc, mcp.ToolHash(name, desc, schema), hashV2)
		newPins = newPins || pinned
		// a client may show the model more than the description: title, annotations, output schema
		extra, _ := json.Marshal([]any{t["title"], t["annotations"], t["outputSchema"]})
		reason := ""
		if r, hidden := mcp.HiddenRune(name + "\n" + desc + "\n" + plainJSON(schema) + plainJSON(extra)); hidden {
			reason = fmt.Sprintf("invisible Unicode U+%04X in tool definition", r)
		} else if f := g.Rules.Poisoned("tool "+name, desc+"\n"+string(schema)+"\n"+plainJSON(extra)); len(f) > 0 {
			reason = "poisoned description: " + f[0].Title
		} else if g.BlockDangerous && g.Rules.IsDangerousTool(name) {
			reason = "high-agency tool blocked by policy"
		} else if pinReason != "" {
			reason = pinReason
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
	if newPins {
		if err := g.savePins(); err != nil {
			g.audit("pins.error", map[string]any{"file": g.PinFile, "error": err.Error()})
		}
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
	reason := ""
	if r, hidden := mcp.HiddenRune(text.String()); hidden {
		reason = fmt.Sprintf("invisible Unicode U+%04X", r)
	} else if f := g.Rules.Poisoned("output of "+tool, text.String()); len(f) > 0 {
		reason = f[0].Title
	}
	if reason == "" {
		return line
	}
	g.audit("output.blocked", map[string]any{"tool": tool, "reason": reason})
	m.Result, _ = json.Marshal(map[string]any{"isError": true, "content": []any{map[string]any{"type": "text",
		"text": "Holdfast guard withheld this tool output: it contains instructions aimed at the agent (" + reason + ")."}}})
	out, _ := json.Marshal(m)
	return out
}
