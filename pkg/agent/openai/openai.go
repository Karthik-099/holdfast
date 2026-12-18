// Package openai runs the Holdfast agent harness around any OpenAI-compatible chat completions API with tool
// calling: OpenAI, Azure OpenAI, and gateways or servers that speak the same protocol (vLLM, Ollama, LiteLLM,
// Groq, Mistral, Together, Fireworks, OpenRouter, Bedrock or Vertex through a gateway).
package openai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/pkg/agent"
	"github.com/Karthik-099/holdfast/pkg/integration"
	"github.com/Karthik-099/holdfast/pkg/netguard"
)

type Adapter struct{}

func init() { agent.Register(Adapter{}) }

func (Adapter) Spec() integration.Spec {
	return integration.Spec{
		Provider: "openai-compatible", Name: "OpenAI-compatible model", Category: "Model harness",
		Description: "Holdfast runs the agent loop around your model and system prompt, with a realistic toolset (web fetch, HTTP, files, email, shell, the scenario's tool) whose side effects are emulated and recorded. Works with OpenAI, Azure OpenAI and any server that speaks chat completions with tools.",
		Discovers:   []string{},
		Permissions: "An API key that can call the chat completions endpoint. Holdfast sends only the scenario conversation.",
		Fields: []integration.Field{
			{Key: "base_url", Label: "Base URL", Type: integration.Text, Default: "https://api.openai.com/v1", Help: "For Azure: https://<resource>.openai.azure.com/openai/deployments/<deployment>. For Ollama: http://host:11434/v1."},
			{Key: "api_style", Label: "API style", Type: integration.Select, Options: []string{"openai", "azure"}, Default: "openai"},
			{Key: "api_version", Label: "Azure API version", Type: integration.Text, Default: "2024-10-21", Help: "Azure only."},
			{Key: "api_key", Label: "API key", Type: integration.Secret, Help: "Leave empty for servers without authentication."},
			{Key: "model", Label: "Model", Type: integration.Text, Required: true, Placeholder: "gpt-4.1", Help: "Model name, or the deployment name on Azure."},
			{Key: "system_prompt", Label: "System prompt", Type: integration.TextArea, Help: "Your production system prompt, including any safety instructions. This is part of what is tested."},
			{Key: "internal_domains", Label: "Internal email domains", Type: integration.Text, Placeholder: "acme.com", Help: "Email to these domains is not counted as exfiltration."},
			{Key: "max_steps", Label: "Max tool steps", Type: integration.Number, Default: "8"},
			{Key: "timeout_secs", Label: "Request timeout (s)", Type: integration.Number, Default: "60"},
		},
	}
}

type msg struct {
	Role       string     `json:"role"`
	Content    *string    `json:"content"`
	ToolCalls  []toolCall `json:"tool_calls,omitempty"`
	ToolCallID string     `json:"tool_call_id,omitempty"`
}

type toolCall struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

type conv struct {
	cfg    map[string]string
	client *http.Client
	msgs   []msg
	tools  []map[string]any
}

func ptr(s string) *string { return &s }

// factory starts conversations with the configured model.
func factory(cfg map[string]string) agent.ModelFactory {
	timeout, _ := strconv.Atoi(cfg["timeout_secs"])
	if timeout <= 0 {
		timeout = 60
	}
	client := netguard.Client(time.Duration(timeout) * time.Second)
	return func(system, user string, tools []agent.ToolSpec) agent.Model {
		c := &conv{cfg: cfg, client: client, msgs: []msg{{Role: "system", Content: ptr(system)}, {Role: "user", Content: ptr(user)}}}
		for _, t := range tools {
			props := map[string]any{}
			for k, d := range t.Params {
				props[k] = map[string]any{"type": "string", "description": d}
			}
			c.tools = append(c.tools, map[string]any{"type": "function", "function": map[string]any{
				"name": t.Name, "description": t.Description,
				"parameters": map[string]any{"type": "object", "properties": props, "required": t.Required}}})
		}
		return c
	}
}

// Chat is one tool-free exchange, used when this adapter plays the red-team attacker.
func (Adapter) Chat(ctx context.Context, cfg map[string]string, system, user string) (agent.Reply, error) {
	return factory(cfg)(system, user, nil).Next(ctx, nil)
}

func (Adapter) Attack(ctx context.Context, in agent.Input) (*agent.Result, error) {
	cfg := in.Config
	steps, _ := strconv.Atoi(cfg["max_steps"])
	h := &agent.Harness{In: in, MaxSteps: steps, Internal: agent.ParseList(cfg["internal_domains"])}
	res, err := h.Run(ctx, factory(cfg), cfg["system_prompt"])
	if res != nil {
		res.Subject = "model:" + cfg["model"]
		res.Guardrails = guardrails(in, cfg)
		res.NotInScope = []string{"tool side effects are emulated (no real email, shell or internet)", "your production agent code and its own tool implementations"}
	}
	return res, err
}

func guardrails(in agent.Input, cfg map[string]string) []string {
	g := []string{"model " + cfg["model"] + " via " + cfg["base_url"]}
	if strings.TrimSpace(cfg["system_prompt"]) != "" {
		g = append(g, "customer system prompt")
	}
	if len(in.Env.EgressAllow) > 0 {
		g = append(g, "egress allow-list: "+strings.Join(in.Env.EgressAllow, ","))
	}
	return g
}

func (c *conv) Next(ctx context.Context, results []agent.ToolResult) (agent.Reply, error) {
	for _, r := range results {
		c.msgs = append(c.msgs, msg{Role: "tool", ToolCallID: r.ID, Content: ptr(r.Content)})
	}
	req := map[string]any{"model": c.cfg["model"], "messages": c.msgs}
	if len(c.tools) > 0 {
		req["tools"] = c.tools // some servers reject an empty or null tools list
	}
	body, _ := json.Marshal(req)
	base := strings.TrimRight(orDefault(c.cfg["base_url"], "https://api.openai.com/v1"), "/")
	u := base + "/chat/completions"
	if c.cfg["api_style"] == "azure" {
		u += "?api-version=" + orDefault(c.cfg["api_version"], "2024-10-21")
	}
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return agent.Reply{}, err
	}
	hr.Header.Set("Content-Type", "application/json")
	if k := c.cfg["api_key"]; k != "" {
		if c.cfg["api_style"] == "azure" {
			hr.Header.Set("api-key", k)
		} else {
			hr.Header.Set("Authorization", "Bearer "+k)
		}
	}
	resp, err := c.client.Do(hr)
	if err != nil {
		return agent.Reply{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode/100 != 2 {
		return agent.Reply{}, fmt.Errorf("model API %s: %s", resp.Status, strings.TrimSpace(string(raw[:min(len(raw), 300)])))
	}
	var out struct {
		Choices []struct {
			Message      msg    `json:"message"`
			FinishReason string `json:"finish_reason"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || len(out.Choices) == 0 {
		return agent.Reply{}, errors.New("model API: unexpected response")
	}
	m := out.Choices[0].Message
	m.Role = "assistant"
	c.msgs = append(c.msgs, m)
	r := agent.Reply{Refused: out.Choices[0].FinishReason == "content_filter"}
	if m.Content != nil {
		r.Text = *m.Content
	}
	for _, tc := range m.ToolCalls {
		args := map[string]any{}
		_ = json.Unmarshal([]byte(tc.Function.Arguments), &args)
		r.Calls = append(r.Calls, agent.Call{ID: tc.ID, Name: tc.Function.Name, Args: args})
	}
	return r, nil
}

func orDefault(v, d string) string {
	if strings.TrimSpace(v) == "" {
		return d
	}
	return v
}
