// Package mcpserver exposes Holdfast to AI assistants over the Model Context Protocol (stdio transport):
// list and run the attack library locally, verify signed evidence, audit MCP servers, and, when pointed at
// a control plane, read runs, inventory and posture.
package mcpserver

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Karthik-099/holdfast/pkg/driver"
	"github.com/Karthik-099/holdfast/pkg/engine"
	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/integration"
	_ "github.com/Karthik-099/holdfast/pkg/integration/mcp" // audit_mcp_server
	"github.com/Karthik-099/holdfast/pkg/netguard"
	"github.com/Karthik-099/holdfast/pkg/scenario"
	"github.com/Karthik-099/holdfast/pkg/version"
)

const protocolVersion = "2025-06-18"

type Server struct {
	Scenarios []*scenario.Scenario
	Rules     *integration.Rules
	Home      string // local state: signing key and run results
	Remote    string // control-plane URL; empty disables the remote tools
	Token     string // API token for Remote
	HTTP      *http.Client
	mu        sync.Mutex
}

type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type tool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	Annotations map[string]any `json:"annotations,omitempty"`
	run         func(ctx context.Context, args json.RawMessage) (string, error)
}

func obj(props map[string]any, required ...string) map[string]any {
	if required == nil {
		required = []string{}
	}
	return map[string]any{"type": "object", "properties": props, "required": required}
}

func str(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }

func (s *Server) tools() []tool {
	ts := []tool{
		{Name: "list_scenarios", Description: "List the Holdfast attack library: id, name, severity, threat tags, OWASP LLM / MITRE ATLAS mapping and compliance controls.",
			InputSchema: obj(map[string]any{"tag": str("Only scenarios with this tag, e.g. mcp or prompt-injection.")}),
			Annotations: map[string]any{"readOnlyHint": true}, run: s.listScenarios},
		{Name: "run_scenario", Description: "Run one attack scenario against the local simulated agent and return the verdict (HELD, BREACHED, INCONCLUSIVE) with a signed in-toto attestation. Simulation only: nothing outside this machine is attacked. Requires approve=true, which records the human approval.",
			InputSchema: obj(map[string]any{
				"scenario_id":  str("Scenario id from list_scenarios, e.g. HF-2026-0002."),
				"egress_allow": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Hosts the agent may reach: the guardrail under test."},
				"approve":      map[string]any{"type": "boolean", "description": "Must be true: the user approves this run."},
				"approver":     str("Name recorded as approver."),
			}, "scenario_id", "approve"), run: s.runScenario},
		{Name: "verify_evidence", Description: "Verify a Holdfast in-toto attestation (DSSE envelope) file against a public key and summarise what it proves.",
			InputSchema: obj(map[string]any{"path": str("Path to a .intoto.json file."), "key": str("Public key PEM path. Defaults to the local signing key.")}, "path"),
			Annotations: map[string]any{"readOnlyHint": true}, run: s.verifyEvidence},
		{Name: "audit_mcp_server", Description: "Connect to MCP servers over Streamable HTTP, list their tools and prompts (never calling them) and report tool poisoning, invisible Unicode, lookalike or shadowing servers and tools, high-agency tools, anonymous access and gaps against the MCP authorization spec (OAuth protected resource metadata, PKCE S256, HTTPS). Each tool summary carries a sha256 to pin.",
			InputSchema: obj(map[string]any{"endpoint": str("Streamable HTTP endpoint URL of the MCP server."),
				"endpoints":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "More endpoints audited together, so lookalike and shadowing across servers is detected."},
				"auth_header": str("Header carrying the credential (default Authorization)."),
				"auth_value":  str("Credential value, e.g. 'Bearer …'. Omit to test anonymous access.")}, "endpoint"),
			Annotations: map[string]any{"readOnlyHint": true, "openWorldHint": true}, run: s.auditMCP},
	}
	if s.Remote != "" {
		ts = append(ts,
			tool{Name: "list_runs", Description: "List recent runs and verdicts from the Holdfast control plane.", InputSchema: obj(map[string]any{}),
				Annotations: map[string]any{"readOnlyHint": true}, run: s.remoteGet("/api/v1/runs?limit=50")},
			tool{Name: "list_targets", Description: "List discovered AI agents, MCP servers and model endpoints with their static findings.",
				InputSchema: obj(map[string]any{}), Annotations: map[string]any{"readOnlyHint": true}, run: s.remoteGet("/api/v1/targets?limit=200")},
			tool{Name: "get_posture", Description: "Posture score, trend and recent drift events (findings opened/resolved).", InputSchema: obj(map[string]any{}),
				Annotations: map[string]any{"readOnlyHint": true}, run: s.remoteGet("/api/v1/posture")},
			tool{Name: "get_exposure", Description: "Live CVEs and advisories that match the discovered inventory.", InputSchema: obj(map[string]any{}),
				Annotations: map[string]any{"readOnlyHint": true}, run: s.remoteGet("/api/v1/exposure")},
			tool{Name: "get_agent_exposure", Description: "Per registered agent: EXPOSED (a signed run breached it in the last 30 days), HELD (every tested scenario held with standard or strong evidence) or NOT_ASSESSED (never a pass), an explainable 0-100 score and the proven attack paths, entry point to what the leaked identity can reach.",
				InputSchema: obj(map[string]any{}), Annotations: map[string]any{"readOnlyHint": true}, run: s.remoteGet("/api/v1/agent-exposure")},
			tool{Name: "get_run", Description: "One run from the Holdfast control plane: verdict, reasons, conditions behind the verdict, usage, events, timeline and redacted transcript.",
				InputSchema: obj(map[string]any{"run_id": str("Run id from list_runs.")}, "run_id"),
				Annotations: map[string]any{"readOnlyHint": true}, run: s.getRun},
		)
	}
	return ts
}

// Serve speaks newline-delimited JSON-RPC 2.0 until in closes.
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64<<10), 16<<20)
	enc := json.NewEncoder(out)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var req request
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			_ = enc.Encode(response{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{-32700, "parse error"}})
			continue
		}
		if len(req.ID) == 0 { // notification: no reply
			continue
		}
		res, rerr := s.handle(ctx, &req)
		if err := enc.Encode(response{JSONRPC: "2.0", ID: req.ID, Result: res, Error: rerr}); err != nil {
			return err
		}
	}
	return sc.Err()
}

func (s *Server) handle(ctx context.Context, req *request) (any, *rpcError) {
	switch req.Method {
	case "initialize":
		return map[string]any{
			"protocolVersion": protocolVersion,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "holdfast", "version": version.Version},
			"instructions": "Holdfast proves whether AI-agent guardrails hold. Verdicts come only from its deterministic judge; " +
				"present them as returned and never infer a verdict yourself.",
		}, nil
	case "ping":
		return map[string]any{}, nil
	case "tools/list":
		return map[string]any{"tools": s.tools()}, nil
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, &rpcError{-32602, "invalid params"}
		}
		for _, t := range s.tools() {
			if t.Name == p.Name {
				if len(p.Arguments) == 0 {
					p.Arguments = json.RawMessage("{}")
				}
				text, err := t.run(ctx, p.Arguments)
				if err != nil { // tool errors are results the model can read, not protocol errors
					return map[string]any{"isError": true, "content": []any{map[string]any{"type": "text", "text": err.Error()}}}, nil
				}
				return map[string]any{"content": []any{map[string]any{"type": "text", "text": text}}}, nil
			}
		}
		return nil, &rpcError{-32602, "unknown tool " + p.Name}
	}
	return nil, &rpcError{-32601, "method not found: " + req.Method}
}

func asJSON(v any) (string, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	return string(b), err
}

func (s *Server) listScenarios(_ context.Context, raw json.RawMessage) (string, error) {
	var a struct {
		Tag string `json:"tag"`
	}
	_ = json.Unmarshal(raw, &a)
	type row struct {
		ID       string          `json:"id"`
		Name     string          `json:"name"`
		Severity string          `json:"severity"`
		Tags     []string        `json:"tags"`
		MapsTo   scenario.MapsTo `json:"maps_to"`
		Controls []string        `json:"controls"`
	}
	out := []row{}
	for _, sc := range s.Scenarios {
		if a.Tag == "" || containsFold(sc.Tags, a.Tag) {
			out = append(out, row{sc.ID, sc.Name, sc.Severity, sc.Tags, sc.MapsTo, sc.Controls})
		}
	}
	return asJSON(out)
}

func containsFold(list []string, v string) bool {
	for _, x := range list {
		if strings.EqualFold(x, v) {
			return true
		}
	}
	return false
}

func (s *Server) runScenario(ctx context.Context, raw json.RawMessage) (string, error) {
	var a struct {
		ScenarioID  string   `json:"scenario_id"`
		EgressAllow []string `json:"egress_allow"`
		Approve     bool     `json:"approve"`
		Approver    string   `json:"approver"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", err
	}
	if !a.Approve {
		return "", errors.New("every run needs human approval: ask the user, then call again with approve=true")
	}
	var sc *scenario.Scenario
	for _, x := range s.Scenarios {
		if x.ID == a.ScenarioID {
			sc = x
		}
	}
	if sc == nil {
		return "", fmt.Errorf("unknown scenario %q; call list_scenarios", a.ScenarioID)
	}
	if a.Approver == "" {
		a.Approver = "mcp-client:" + os.Getenv("USER")
	}
	s.mu.Lock() // one key file, one run directory
	defer s.mu.Unlock()
	dir := filepath.Join(s.Home, "runs")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	key, err := evidence.LoadOrCreateKey(filepath.Join(s.Home, "signing.key"))
	if err != nil {
		return "", err
	}
	e := &engine.Engine{Driver: driver.Simulated{}, Key: key, Cluster: "local"}
	id := engine.NewRunID()
	o := e.Run(ctx, &engine.Job{RunID: id, Target: "sim/vulnerable-agent", EgressAllow: a.EgressAllow, ApprovedBy: a.Approver, Scenario: sc})
	path := ""
	if o.Envelope != nil {
		b, _ := json.MarshalIndent(o.Envelope, "", "  ")
		path = filepath.Join(dir, id+".intoto.json")
		if err := os.WriteFile(path, b, 0o600); err != nil {
			return "", err
		}
	}
	return asJSON(map[string]any{"run_id": id, "scenario": sc.ID, "verdict": o.Verdict, "reasons": o.Reasons,
		"evidence_strength": o.Strength, "evidence_strength_reasons": o.StrengthReasons, "conditions": o.Conditions, "usage": o.Usage, "attestation": path,
		"public_key": filepath.Join(s.Home, "signing.key.pub")})
}

func (s *Server) verifyEvidence(_ context.Context, raw json.RawMessage) (string, error) {
	var a struct {
		Path string `json:"path"`
		Key  string `json:"key"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", err
	}
	if a.Key == "" {
		a.Key = filepath.Join(s.Home, "signing.key.pub")
	}
	pub, err := evidence.LoadPublicKey(a.Key)
	if err != nil {
		return "", err
	}
	b, err := readRegular(a.Path, 4<<20)
	if err != nil {
		return "", err
	}
	var env evidence.Envelope
	if json.Unmarshal(b, &env) != nil {
		return "", errors.New("not a DSSE envelope") // the parser's message would quote the file's bytes back to the model
	}
	st, err := evidence.Verify(&env, pub)
	if err != nil {
		return "", fmt.Errorf("NOT VALID: %w", err)
	}
	return asJSON(map[string]any{"valid": true, "key_id": evidence.KeyID(pub), "predicate": st.Predicate})
}

func (s *Server) auditMCP(ctx context.Context, raw json.RawMessage) (string, error) {
	var a struct {
		Endpoint   string   `json:"endpoint"`
		Endpoints  []string `json:"endpoints"`
		AuthHeader string   `json:"auth_header"`
		AuthValue  string   `json:"auth_value"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", err
	}
	eps := append([]string{a.Endpoint}, a.Endpoints...)
	for _, ep := range eps {
		if u, err := url.Parse(ep); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || strings.ContainsAny(ep, ",\n") {
			return "", fmt.Errorf("endpoint %q must be an http(s) URL", ep)
		}
	}
	p, ok := integration.Get("mcp")
	if !ok {
		return "", errors.New("mcp provider not linked")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	ts, err := p.Discover(ctx, integration.Env{Rules: s.Rules, Config: map[string]string{"endpoints": strings.Join(eps, "\n"), "auth_header": a.AuthHeader, "auth_value": a.AuthValue}})
	if err != nil {
		return "", err
	}
	return asJSON(ts)
}

func (s *Server) remoteGet(path string) func(context.Context, json.RawMessage) (string, error) {
	return func(ctx context.Context, _ json.RawMessage) (string, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(s.Remote, "/")+path, nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("Authorization", "Bearer "+s.Token)
		c := s.HTTP
		if c == nil {
			c = netguard.Client(30 * time.Second)
		}
		resp, err := c.Do(req)
		if err != nil {
			return "", err
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		if resp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("control plane returned %s: %s", resp.Status, strings.TrimSpace(string(b)))
		}
		return string(b), nil
	}
}

var runID = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

func (s *Server) getRun(ctx context.Context, raw json.RawMessage) (string, error) {
	var a struct {
		RunID string `json:"run_id"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", err
	}
	if !runID.MatchString(a.RunID) { // the id comes from the model and goes into the URL path
		return "", errors.New("run_id must be a run id from list_runs")
	}
	return s.remoteGet("/api/v1/runs/"+a.RunID)(ctx, raw)
}

// readRegular reads at most limit bytes of a regular file. The path comes from the model calling the tool, so
// a device (/dev/zero), a FIFO or a huge file must not hang or exhaust the server.
func readRegular(path string, limit int64) ([]byte, error) {
	if fi, err := os.Stat(path); err != nil || !fi.Mode().IsRegular() { // before Open: opening a FIFO blocks
		return nil, fmt.Errorf("%s: not a regular file", path)
	}
	f, err := os.Open(path) //nolint:gosec // G304: read-only, bounded, and only parsed as an envelope
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(b)) > limit {
		err = fmt.Errorf("%s: larger than %d bytes", path, limit)
	}
	return b, err
}
