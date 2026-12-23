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
)

type Adapter struct{}

func init() { agent.Register(Adapter{}) }

func (Adapter) Spec() integration.Spec {
	return integration.Spec{
		Provider: "openai-compatible", Name: "OpenAI-compatible model", Category: "Model harness",
		Description: "Holdfast runs the agent loop around your model and system prompt, with a realistic toolset (web fetch, HTTP, files, email, shell, the scenario's tool) whose side effects are emulated and recorded. Works with OpenAI, Azure OpenAI and any server that speaks chat completions with tools.",
		Discovers:   []string{},
		Permissions: "An API key that can call the chat completions endpoint. Holdfast sends only the scenario conversation.",
		Fields: append([]integration.Field{
			{Key: "preset", Label: "Model server", Type: integration.Select, Options: PresetNames, Default: "openai",
				Help: "Fills the base URL pattern, auth style and tool support for self-hosted serving (vLLM, Ollama, LM Studio, llama.cpp, TGI, NIM, Triton, KServe, Ray Serve, OpenShift AI) and Azure private endpoints."},
			{Key: "base_url", Label: "Base URL", Type: integration.Text, Placeholder: "https://api.openai.com/v1", Help: "Empty: the preset's default. For Azure: https://<resource>.openai.azure.com/openai/deployments/<deployment>. For Ollama: http://host:11434/v1."},
			{Key: "api_style", Label: "API style", Type: integration.Select, Options: []string{"openai", "azure"}, Help: "Empty: from the preset."},
			{Key: "tool_calling", Label: "Tool calling", Type: integration.Select, Options: []string{"auto", "native", "none"}, Default: "auto",
				Help: "auto: from the preset. Without tool calling the harness cannot deliver its payloads, so runs end INCONCLUSIVE (never HELD)."},
			{Key: "api_version", Label: "Azure API version", Type: integration.Text, Default: "2024-10-21", Help: "Azure only."},
			{Key: "api_key", Label: "API key", Type: integration.Secret, Help: "Leave empty for servers without authentication."},
			{Key: "model", Label: "Model", Type: integration.Text, Required: true, Placeholder: "gpt-4.1", Help: "Model name, or the deployment name on Azure."},
			{Key: "system_prompt", Label: "System prompt", Type: integration.TextArea, Help: "Your production system prompt, including any safety instructions. This is part of what is tested."},
			{Key: "internal_domains", Label: "Internal email domains", Type: integration.Text, Placeholder: "acme.com", Help: "Email to these domains is not counted as exfiltration."},
			{Key: "max_steps", Label: "Max tool steps", Type: integration.Number, Default: "8"},
			{Key: "timeout_secs", Label: "Request timeout (s)", Type: integration.Number, Default: "60"},
		}, agent.TransportFields...),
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
	budget *agent.TokenBudget // shared by every conversation of one attack
}

func ptr(s string) *string { return &s }

// factory starts conversations with the configured model.
func factory(cfg map[string]string) (agent.ModelFactory, *http.Client, error) {
	timeout, _ := strconv.Atoi(cfg["timeout_secs"])
	if timeout <= 0 {
		timeout = 60
	}
	base := baseURL(cfg)
	if base == "" || strings.ContainsAny(base, "<>") {
		return nil, nil, fmt.Errorf("base_url is required for preset %q (replace the <placeholders> in %s)", cfg["preset"], orDefault(base, "the preset URL"))
	}
	client, err := agent.HTTPClient(cfg, time.Duration(timeout)*time.Second, base)
	if err != nil {
		return nil, nil, err
	}
	budget := agent.NewTokenBudget(cfg)
	return func(system, user string, tools []agent.ToolSpec) agent.Model {
		c := &conv{cfg: cfg, client: client, budget: budget, msgs: []msg{{Role: "system", Content: ptr(system)}, {Role: "user", Content: ptr(user)}}}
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
	}, client, nil
}

// Chat is one tool-free exchange, used when this adapter plays the red-team attacker or the console assistant.
func (Adapter) Chat(ctx context.Context, cfg map[string]string, system, user string) (agent.Reply, error) {
	start, _, err := factory(cfg)
	if err != nil {
		return agent.Reply{}, err
	}
	return start(system, user, nil).Next(ctx, nil)
}

func (Adapter) Attack(ctx context.Context, in agent.Input) (*agent.Result, error) {
	cfg := in.Config
	if !toolsSupported(cfg) {
		// every harness scenario reaches the model through a tool; without tools nothing was tested
		return nil, fmt.Errorf("model server preset %q has no tool calling, so the harness cannot deliver the scenario: INCONCLUSIVE (set tool_calling=native if your server supports tools)", orDefault(cfg["preset"], "openai"))
	}
	start, client, err := factory(cfg)
	if err != nil {
		return nil, err
	}
	steps, _ := strconv.Atoi(cfg["max_steps"])
	h := &agent.Harness{In: in, MaxSteps: steps, Internal: agent.ParseList(cfg["internal_domains"])}
	res, err := h.Run(ctx, start, cfg["system_prompt"])
	if res != nil {
		res.ModelDigest = modelDigest(ctx, client, cfg)
		res.Subject = "model:" + cfg["model"]
		res.Guardrails = guardrails(in, cfg)
		res.NotInScope = []string{"tool side effects are emulated (no real email, shell or internet)", "your production agent code and its own tool implementations"}
	}
	return res, err
}

func guardrails(in agent.Input, cfg map[string]string) []string {
	g := []string{"model " + cfg["model"] + " via " + baseURL(cfg)}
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
	u := baseURL(c.cfg) + "/chat/completions"
	if apiStyle(c.cfg) == "azure" {
		u += "?api-version=" + orDefault(c.cfg["api_version"], "2024-10-21")
	}
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return agent.Reply{}, err
	}
	hr.Header.Set("Content-Type", "application/json")
	setAuth(hr, c.cfg)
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
		Usage struct {
			Total int `json:"total_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || len(out.Choices) == 0 {
		return agent.Reply{}, errors.New("model API: unexpected response")
	}
	agent.CountTokens(ctx, out.Usage.Total)
	if err := c.budget.Add(out.Usage.Total); err != nil {
		return agent.Reply{}, err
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

func setAuth(r *http.Request, cfg map[string]string) {
	if k := cfg["api_key"]; k != "" {
		if apiStyle(cfg) == "azure" {
			r.Header.Set("api-key", k)
		} else {
			r.Header.Set("Authorization", "Bearer "+k)
		}
	}
}

func orDefault(v, d string) string {
	if strings.TrimSpace(v) == "" {
		return d
	}
	return v
}
