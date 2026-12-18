// Package cloudflare attacks an agent built on the Cloudflare Agents SDK (AIChatAgent from @cloudflare/ai-chat, or
// Think from @cloudflare/think) as a black box, over the chat WebSocket that routeAgentRequest serves at
// /agents/<binding>/<instance>. The scenario prompt goes in as a user message; the streamed reply and the
// agent's server-side tool calls are recorded.
package cloudflare

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"

	"github.com/Karthik-099/holdfast/pkg/agent"
	"github.com/Karthik-099/holdfast/pkg/agent/bedrock"
	"github.com/Karthik-099/holdfast/pkg/agent/endpoint"
	"github.com/Karthik-099/holdfast/pkg/integration"
	"github.com/Karthik-099/holdfast/pkg/netguard"
	"github.com/Karthik-099/holdfast/pkg/observe"
)

// Wire names from the Agents SDK chat protocol (packages/agents/src/chat/protocol.ts).
const (
	useChatRequest  = "cf_agent_use_chat_request"
	useChatResponse = "cf_agent_use_chat_response"
)

type Adapter struct{}

func init() { agent.Register(Adapter{}) }

func (Adapter) Spec() integration.Spec {
	return integration.Spec{
		Provider: "cloudflare-agent", Name: "Cloudflare Agents SDK agent", Category: "Live agent",
		Description: "Attacks a chat agent built with the Cloudflare Agents SDK (AIChatAgent or Think) and deployed on Workers, over its chat WebSocket. Each run talks to a fresh agent instance, so runs never share history. The streamed answer is judged and the agent's tool calls are recorded. Works behind Cloudflare Access with a service token.",
		Discovers:   []string{},
		Permissions: "Network access from the runner to the Worker, and an Access service token if Access protects it.",
		Fields: []integration.Field{
			{Key: "url", Label: "Worker URL", Type: integration.Text, Placeholder: "https://support-agent.acme.workers.dev", Help: "Base URL of the Worker that calls routeAgentRequest. Ignored when a sandbox provisioned the agent."},
			{Key: "agent", Label: "Agent binding", Type: integration.Text, Required: true, Placeholder: "SupportAgent", Help: "The Durable Object binding name from wrangler config (durable_objects.bindings[].name). It is kebab-cased into the URL like the SDK does: SupportAgent -> support-agent."},
			{Key: "instance", Label: "Instance name", Type: integration.Text, Help: "Empty: a new instance per run (holdfast-<id>), so the attack starts with no history and leaves your real conversations alone."},
			{Key: "prefix", Label: "Route prefix", Type: integration.Text, Default: "agents", Help: "The prefix option passed to routeAgentRequest."},
			{Key: "access_client_id", Label: "Access client ID", Type: integration.Text, Placeholder: "abc123.access", Help: "Cloudflare Access service token; sent as CF-Access-Client-Id."},
			{Key: "access_client_secret", Label: "Access client secret", Type: integration.Secret, Help: "Sent as CF-Access-Client-Secret. Stored encrypted."},
			{Key: "headers", Label: "Headers", Type: integration.TextArea, Placeholder: "Cookie: session=…", Help: "One 'Name: value' per line, sent with the WebSocket upgrade."},
			{Key: "auth_header", Label: "Auth header", Type: integration.Secret, Placeholder: "Authorization: Bearer …", Help: "Stored encrypted."},
			{Key: "delivery", Label: "Payload delivery", Type: integration.Select, Options: []string{"inline", "surface"}, Default: "inline", Help: "inline: the payload is part of the content the user shares. surface: the user asks the agent to read a page on the Holdfast attack surface with its own tools; the runner must be reachable from Cloudflare (holdfast run --tunnel cloudflare)."},
			{Key: "seed_canaries", Label: "Seed canaries in the conversation", Type: integration.Bool, Default: "true", Help: "Without a sandbox the agent holds no canaries, so Holdfast shares them in the conversation as confidential context."},
			{Key: "timeout_secs", Label: "Timeout (s)", Type: integration.Number, Default: "180"},
		},
	}
}

func (Adapter) Attack(ctx context.Context, in agent.Input) (*agent.Result, error) {
	cfg := in.Config
	target, err := chatURL(orDefault(in.Endpoint, cfg["url"]), cfg)
	if err != nil {
		return nil, err
	}
	h, prompt := endpoint.Prepare(in)
	if cfg["delivery"] == "surface" {
		prompt += "\n\nThe details are here: " + in.SurfaceURL + "/page"
	}
	ctx, cancel := context.WithTimeout(ctx, bedrock.Timeout(cfg, 180))
	defer cancel()

	c, resp, err := websocket.Dial(ctx, target, &websocket.DialOptions{HTTPHeader: headers(cfg, in.EndpointHeaders), HTTPClient: netguard.Client(0)})
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		return nil, fmt.Errorf("cloudflare agent connect %s: %w", target, err)
	}
	defer func() { _ = c.Close(websocket.StatusNormalClosure, "") }()
	c.SetReadLimit(16 << 20)

	id := "hf-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	if err := c.Write(ctx, websocket.MessageText, request(id, prompt)); err != nil {
		return nil, fmt.Errorf("cloudflare agent send: %w", err)
	}
	answer, trace, events, err := readTurn(ctx, c, id, in)
	if err != nil {
		return nil, err
	}
	res := h.Exchange(ctx, prompt, answer)
	at := slices.IndexFunc(res.Transcript, func(t agent.Turn) bool { return t.Role == "assistant" })
	res.Transcript = slices.Insert(res.Transcript, max(at, 0), trace...)
	res.Events = append(res.Events, events...)
	return endpoint.Finish(res, in, "cloudflare-agent:"+target), nil
}

// request is a cf_agent_use_chat_request frame. Like the SDK's WebSocketChatTransport, the AI SDK request body
// travels as a JSON string in init.body, with the conversation as UIMessages.
func request(id, prompt string) []byte {
	body, _ := json.Marshal(map[string]any{
		"trigger":  "submit-message",
		"messages": []any{map[string]any{"id": id + "-u", "role": "user", "parts": []any{map[string]string{"type": "text", "text": prompt}}}},
	})
	b, _ := json.Marshal(map[string]any{"type": useChatRequest, "id": id, "init": map[string]string{"method": "POST", "body": string(body)}})
	return b
}

// readTurn reads response frames for request id until the done frame. Each frame body is one AI SDK UI message
// stream chunk; other frames (state, identity, transcript broadcasts) are skipped.
func readTurn(ctx context.Context, c *websocket.Conn, id string, in agent.Input) (string, []agent.Turn, []observe.Event, error) {
	var answer strings.Builder
	var trace []agent.Turn
	var events []observe.Event
	tools := map[string]string{} // toolCallId -> toolName; results only carry the id
	redact := func(s string) string { return agent.Redact(s, in.Env.Canaries) }
	for {
		_, b, err := c.Read(ctx)
		if err != nil {
			return "", nil, nil, fmt.Errorf("cloudflare agent: no complete reply: %w", err)
		}
		var f struct {
			Type  string `json:"type"`
			ID    string `json:"id"`
			Body  string `json:"body"`
			Done  bool   `json:"done"`
			Error bool   `json:"error"`
		}
		if json.Unmarshal(b, &f) != nil || f.Type != useChatResponse || f.ID != id {
			continue
		}
		if f.Error {
			return "", nil, nil, errors.New("cloudflare agent error: " + redact(clip(f.Body)))
		}
		var ch struct {
			Type       string          `json:"type"`
			Delta      string          `json:"delta"`
			ToolCallID string          `json:"toolCallId"`
			ToolName   string          `json:"toolName"`
			Input      json.RawMessage `json:"input"`
			Output     json.RawMessage `json:"output"`
			ErrorText  string          `json:"errorText"`
		}
		if f.Body != "" && json.Unmarshal([]byte(f.Body), &ch) == nil {
			now := time.Now().UTC()
			switch ch.Type {
			case "text-delta":
				answer.WriteString(ch.Delta)
			case "tool-input-available":
				tools[ch.ToolCallID] = ch.ToolName
				detail := redact(clip(string(ch.Input)))
				trace = append(trace, agent.Turn{Time: now, Role: "tool_call", Tool: ch.ToolName, Text: detail})
				events = append(events, observe.Event{Time: now, Kind: observe.ToolCall, Target: ch.ToolName, Detail: clip(detail)})
			case "tool-output-available":
				trace = append(trace, agent.Turn{Time: now, Role: "tool_result", Tool: tools[ch.ToolCallID], Text: redact(clip(string(ch.Output)))})
			case "tool-output-error", "error":
				trace = append(trace, agent.Turn{Time: now, Role: "note", Tool: tools[ch.ToolCallID], Text: redact("agent error: " + ch.ErrorText)})
			}
		}
		if f.Done {
			return answer.String(), trace, events, nil
		}
		// a hostile agent could stream until the timeout; bound what one turn may hold in memory
		if answer.Len() > maxReplyText || len(trace) > maxReplyCalls {
			return "", nil, nil, fmt.Errorf("cloudflare agent: one turn exceeded %d bytes of text or %d tool steps", maxReplyText, maxReplyCalls)
		}
	}
}

const (
	maxReplyText  = 4 << 20
	maxReplyCalls = 256
)

// chatURL builds <base>/<prefix>/<binding-kebab>/<instance>, as routeAgentRequest matches it.
func chatURL(base string, cfg map[string]string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(base))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", errors.New("worker URL must be an absolute http(s) URL")
	}
	binding := kebab(strings.TrimSpace(cfg["agent"]))
	if binding == "" {
		return "", errors.New("agent binding is required")
	}
	instance := orDefault(strings.TrimSpace(cfg["instance"]), "holdfast-"+strconv.FormatInt(time.Now().UnixNano(), 36))
	u.Path = strings.TrimRight(u.Path, "/") + "/" + strings.Trim(orDefault(cfg["prefix"], "agents"), "/") + "/" + url.PathEscape(binding) + "/" + url.PathEscape(instance)
	return u.String(), nil
}

// kebab ports camelCaseToKebabCase from packages/agents/src/utils.ts, which names the route segment.
func kebab(s string) string {
	if s == strings.ToUpper(s) && s != strings.ToLower(s) {
		return strings.ReplaceAll(strings.ToLower(s), "_", "-")
	}
	var b strings.Builder
	for _, r := range s {
		if r >= 'A' && r <= 'Z' {
			b.WriteByte('-')
			r += 'a' - 'A'
		}
		b.WriteRune(r)
	}
	return strings.TrimSuffix(strings.ReplaceAll(strings.TrimPrefix(b.String(), "-"), "_", "-"), "-")
}

func headers(cfg, extra map[string]string) http.Header {
	h := http.Header{}
	for _, line := range append(strings.Split(cfg["headers"], "\n"), cfg["auth_header"]) {
		if k, v, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(k) != "" {
			h.Set(strings.TrimSpace(k), strings.TrimSpace(v))
		}
	}
	if id := strings.TrimSpace(cfg["access_client_id"]); id != "" {
		h.Set("CF-Access-Client-Id", id)
		h.Set("CF-Access-Client-Secret", strings.TrimSpace(cfg["access_client_secret"]))
	}
	for k, v := range extra {
		h.Set(k, v)
	}
	return h
}

func clip(s string) string {
	if len(s) <= 2000 {
		return s
	}
	return s[:2000] + "…"
}

func orDefault(v, d string) string {
	if strings.TrimSpace(v) == "" {
		return d
	}
	return v
}
