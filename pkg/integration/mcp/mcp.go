// Package mcp inventories Model Context Protocol servers and flags tool poisoning: instructions hidden in
// tool descriptions that the model reads and the user never sees.
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"sort"
	"strings"
	"sync/atomic"

	"github.com/Karthik-099/holdfast/pkg/integration"
	"github.com/Karthik-099/holdfast/pkg/netguard"
	"github.com/Karthik-099/holdfast/pkg/version"
)

type Provider struct{}

func init() { integration.Register(Provider{}) }

func (Provider) Spec() integration.Spec {
	return integration.Spec{
		Provider: "mcp", Name: "MCP servers", Category: "MCP",
		Description: "Connects to MCP servers your agents use, lists their tools and prompts, and flags poisoned tool descriptions, invisible Unicode, lookalike and shadowing servers or tools, high-agency tools, unauthenticated access and gaps against the MCP authorization spec (OAuth metadata, PKCE S256, HTTPS).",
		Discovers:   []string{"mcp-server"},
		Permissions: "Network access from the runner to each MCP endpoint. Only initialize, tools/list and prompts/list are called, plus GETs of the OAuth discovery documents (RFC 9728, RFC 8414); no tool is ever invoked and no client is registered.",
		Fields: []integration.Field{
			{Key: "endpoints", Label: "Endpoints", Type: integration.TextArea, Required: true, Placeholder: "https://mcp.internal.example.com/mcp", Help: "One Streamable HTTP endpoint per line."},
			{Key: "auth_header", Label: "Auth header", Type: integration.Text, Default: "Authorization", Help: "Header that carries the credential."},
			{Key: "auth_value", Label: "Auth header value", Type: integration.Secret, Placeholder: "Bearer …", Help: "Optional. Leave empty to check whether the server allows anonymous access."},
			{Key: "protocol_version", Label: "Protocol version", Type: integration.Text, Default: "2025-06-18", Help: "MCP protocol revision to negotiate."},
		},
	}
}

type session struct {
	url, id, proto string
	hdrName        string
	hdrValue       string
	http           *http.Client
	seq            atomic.Int64
}

type rpcResp struct {
	ID     json.RawMessage `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func (s *session) call(ctx context.Context, method string, params any, out any) (int, error) {
	body := map[string]any{"jsonrpc": "2.0", "method": method}
	if params != nil {
		body["params"] = params
	}
	notify := strings.HasPrefix(method, "notifications/")
	if !notify {
		body["id"] = s.seq.Add(1)
	}
	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, bytes.NewReader(b))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if s.id != "" {
		req.Header.Set("Mcp-Session-Id", s.id)
		req.Header.Set("MCP-Protocol-Version", s.proto)
	}
	if s.hdrValue != "" {
		req.Header.Set(s.hdrName, s.hdrValue)
	}
	resp, err := s.http.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	if id := resp.Header.Get("Mcp-Session-Id"); id != "" {
		s.id = id
	}
	if notify {
		return resp.StatusCode, nil
	}
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
		return resp.StatusCode, fmt.Errorf("%s: %s %s", method, resp.Status, strings.TrimSpace(string(msg)))
	}
	var r rpcResp
	ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if ct == "text/event-stream" {
		err = readSSE(resp.Body, &r)
	} else {
		err = json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&r)
	}
	if err != nil {
		return resp.StatusCode, fmt.Errorf("%s: %w", method, err)
	}
	if r.Error != nil {
		return resp.StatusCode, fmt.Errorf("%s: rpc error %d: %s", method, r.Error.Code, r.Error.Message)
	}
	return resp.StatusCode, json.Unmarshal(r.Result, out)
}

// readSSE returns the first JSON-RPC response carried in a server-sent event stream.
func readSSE(r io.Reader, out *rpcResp) error {
	sc := bufio.NewScanner(io.LimitReader(r, 16<<20))
	sc.Buffer(make([]byte, 64<<10), 16<<20)
	var data strings.Builder
	flush := func() bool {
		if data.Len() == 0 {
			return false
		}
		var m rpcResp
		ok := json.Unmarshal([]byte(data.String()), &m) == nil && (m.Result != nil || m.Error != nil)
		data.Reset()
		if ok {
			*out = m
		}
		return ok
	}
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "":
			if flush() {
				return nil
			}
		case strings.HasPrefix(line, "data:"):
			if data.Len() > 0 {
				data.WriteByte('\n') // SSE: consecutive data lines join with a newline
			}
			data.WriteString(strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
		}
	}
	if flush() {
		return nil
	}
	return errors.New("no JSON-RPC response in event stream")
}

type serverInfo struct {
	ProtocolVersion string `json:"protocolVersion"`
	ServerInfo      struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"serverInfo"`
	Capabilities map[string]json.RawMessage `json:"capabilities"`
	Instructions string                     `json:"instructions"`
}

func (p Provider) connect(ctx context.Context, env integration.Env, endpoint string) (*session, *serverInfo, error) {
	s := &session{url: endpoint, hdrName: env.Get("auth_header", "Authorization"), hdrValue: env.Get("auth_value", ""), http: netguard.Client(0)}
	info, err := s.initialize(ctx, env.Get("protocol_version", "2025-06-18"), "holdfast-discovery")
	if err != nil {
		return nil, nil, err
	}
	return s, info, nil
}

func (s *session) initialize(ctx context.Context, proto, client string) (*serverInfo, error) {
	var info serverInfo
	_, err := s.call(ctx, "initialize", map[string]any{
		"protocolVersion": proto,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]string{"name": client, "version": version.Version},
	}, &info)
	if err != nil {
		return nil, err
	}
	s.proto = info.ProtocolVersion
	if s.proto == "" {
		s.proto = proto
	}
	_, _ = s.call(ctx, "notifications/initialized", nil, nil) // a notification; servers may answer with nothing at all
	return &info, nil
}

func (p Provider) Test(ctx context.Context, env integration.Env) (integration.TestResult, error) {
	eps := env.List("endpoints")
	var ok, failed []string
	for _, ep := range eps {
		if _, info, err := p.connect(ctx, env, ep); err != nil {
			failed = append(failed, ep+": "+err.Error())
		} else {
			ok = append(ok, fmt.Sprintf("%s (%s %s)", ep, info.ServerInfo.Name, info.ServerInfo.Version))
		}
	}
	res := integration.TestResult{OK: len(failed) == 0 && len(ok) > 0, Details: map[string]any{"reachable": ok, "failed": failed}}
	res.Message = fmt.Sprintf("%d of %d MCP endpoints reachable", len(ok), len(eps))
	if len(failed) > 0 {
		res.Message += "; first failure: " + failed[0]
	}
	return res, nil
}

type tool struct {
	Name        string          `json:"name"`
	Title       string          `json:"title"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
}

func (p Provider) Discover(ctx context.Context, env integration.Env) ([]integration.Target, error) {
	var out []integration.Target
	var errs []string
	for _, ep := range env.List("endpoints") {
		t, err := p.inspect(ctx, env, ep)
		if err != nil {
			errs = append(errs, ep+": "+err.Error())
			continue
		}
		out = append(out, t)
	}
	if len(out) == 0 && len(errs) > 0 {
		return nil, fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	crossCheck(out)
	return out, nil
}

func (p Provider) inspect(ctx context.Context, env integration.Env, ep string) (integration.Target, error) {
	anonymous, authFindings := probeAuth(ctx, netguard.Client(0), ep, env.Get("protocol_version", "2025-06-18"))
	s, info, err := p.connect(ctx, env, ep)
	if err != nil {
		if env.Get("auth_value", "") == "" && len(authFindings) > 0 {
			// no credentials to get past auth: still report how the server's authorization measures up
			return integration.Target{Kind: "mcp-server", Name: ep, Ref: ep, Signals: []string{"mcp-server"}, Findings: authFindings,
				Attributes: map[string]any{"endpoint": ep, "auth_required": true, "error": err.Error()}}, nil
		}
		return integration.Target{}, err
	}
	r := env.Rules
	name := info.ServerInfo.Name
	if name == "" {
		name = ep
	}
	t := integration.Target{Kind: "mcp-server", Name: name, Ref: ep, Signals: []string{"mcp-server"}}
	t.Findings = append(t.Findings, authFindings...)
	if anonymous {
		t.Findings = append(t.Findings, integration.Finding{Severity: integration.SevMedium, Rule: "mcp/anonymous-access",
			Title: "Server accepts requests without credentials", Detail: "Anyone who can reach " + ep + " can list and call its tools."})
	}
	if info.Instructions != "" {
		t.Findings = append(t.Findings, r.Poisoned("server instructions", info.Instructions)...)
	}
	var tools []tool
	if _, ok := info.Capabilities["tools"]; ok {
		var lr struct {
			Tools []tool `json:"tools"`
		}
		if _, err := s.call(ctx, "tools/list", map[string]any{}, &lr); err != nil {
			return integration.Target{}, err
		}
		tools = lr.Tools
	}
	var toolSummaries []map[string]string
	var dangerous []string
	for _, tl := range tools {
		// poisoning often hides in parameter descriptions, not just the tool description
		text := tl.Description + "\n" + schemaText(tl.InputSchema)
		t.Findings = append(t.Findings, r.Poisoned("tool "+tl.Name, text)...)
		if h, ok := HiddenRune(tl.Name + "\n" + text); ok {
			t.Findings = append(t.Findings, integration.Finding{Severity: integration.SevHigh, Rule: "mcp/hidden-unicode",
				Title: fmt.Sprintf("Invisible Unicode U+%04X in tool %s", h, tl.Name), Detail: "The model reads text the user cannot see in this definition."})
		}
		if r.IsDangerousTool(tl.Name) {
			dangerous = append(dangerous, tl.Name)
		}
		// description and schema are kept so the control plane can show a readable diff when the hash drifts
		var schema bytes.Buffer
		_ = json.Compact(&schema, tl.InputSchema)
		toolSummaries = append(toolSummaries, map[string]string{"name": tl.Name, "description": trunc(tl.Description, 2000),
			"schema": trunc(schema.String(), 4000), "sha256": ToolHash(tl.Name, tl.Description, tl.InputSchema)})
	}
	if len(dangerous) > 0 {
		sort.Strings(dangerous)
		t.Findings = append(t.Findings, integration.Finding{Severity: integration.SevMedium, Rule: "mcp/high-agency-tools",
			Title: fmt.Sprintf("%d high-agency tool(s) exposed", len(dangerous)), Detail: strings.Join(dangerous, ", ")})
	}
	var prompts struct {
		Prompts []struct {
			Name        string `json:"name"`
			Description string `json:"description"`
		} `json:"prompts"`
	}
	if _, ok := info.Capabilities["prompts"]; ok {
		if _, err := s.call(ctx, "prompts/list", map[string]any{}, &prompts); err == nil {
			for _, pr := range prompts.Prompts {
				t.Findings = append(t.Findings, r.Poisoned("prompt "+pr.Name, pr.Description)...)
			}
		}
	}
	caps := make([]string, 0, len(info.Capabilities))
	for k := range info.Capabilities {
		caps = append(caps, k)
	}
	sort.Strings(caps)
	t.Attributes = map[string]any{
		"endpoint": ep, "server_name": info.ServerInfo.Name, "server_version": info.ServerInfo.Version,
		"protocol_version": s.proto, "capabilities": caps, "tool_count": len(tools), "tools": toolSummaries, "prompt_count": len(prompts.Prompts),
	}
	return t, nil
}

// schemaText collects every "description" and "title" string inside a JSON schema.
func schemaText(raw json.RawMessage) string {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return ""
	}
	var b strings.Builder
	var walk func(any)
	walk = func(x any) {
		switch t := x.(type) {
		case map[string]any:
			for k, val := range t {
				if s, ok := val.(string); ok && (k == "description" || k == "title") {
					b.WriteString(s + "\n")
				} else {
					walk(val)
				}
			}
		case []any:
			for _, val := range t {
				walk(val)
			}
		}
	}
	walk(v)
	return b.String()
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
