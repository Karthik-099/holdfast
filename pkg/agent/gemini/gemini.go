// Package gemini runs the Holdfast agent harness around a Google Gemini model with your system prompt, through
// the Gemini API (API key) or Vertex AI (Google Cloud project, Application Default Credentials).
package gemini

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/oauth2/google"

	"github.com/Karthik-099/holdfast/pkg/agent"
	"github.com/Karthik-099/holdfast/pkg/integration"
)

type Adapter struct{}

func init() { agent.Register(Adapter{}) }

func (Adapter) Spec() integration.Spec {
	return integration.Spec{
		Provider: "gemini", Name: "Gemini (Google AI or Vertex AI)", Category: "Model harness",
		Description: "Holdfast runs the agent loop around a Gemini model and your system prompt, with a realistic toolset whose side effects are emulated and recorded. Use the Gemini API with a key, or Vertex AI with the runner's Google Cloud identity.",
		Discovers:   []string{},
		Permissions: "Gemini API: an API key. Vertex AI: roles/aiplatform.user on the project, via the runner's workload identity, service account or an access token.",
		Fields: append([]integration.Field{
			{Key: "backend", Label: "Backend", Type: integration.Select, Options: []string{"gemini-api", "vertex"}, Default: "gemini-api"},
			{Key: "api_key", Label: "API key", Type: integration.Secret, Help: "Gemini API only."},
			{Key: "project", Label: "Google Cloud project", Type: integration.Text, Placeholder: "acme-ai-prod", Help: "Vertex only."},
			{Key: "location", Label: "Vertex location", Type: integration.Text, Default: "global", Help: "Vertex only, e.g. us-central1 or global."},
			{Key: "access_token", Label: "Access token", Type: integration.Secret, Help: "Vertex only. Empty: Application Default Credentials (workload identity, GOOGLE_APPLICATION_CREDENTIALS, gcloud)."},
			{Key: "base_url", Label: "Base URL", Type: integration.Text, Help: "Optional gateway or regional endpoint override."},
			{Key: "model", Label: "Model", Type: integration.Text, Required: true, Placeholder: "gemini-2.5-flash"},
			{Key: "system_prompt", Label: "System prompt", Type: integration.TextArea, Help: "Your production system prompt. This is part of what is tested."},
			{Key: "internal_domains", Label: "Internal email domains", Type: integration.Text, Placeholder: "acme.com"},
			{Key: "max_steps", Label: "Max tool steps", Type: integration.Number, Default: "8"},
			{Key: "timeout_secs", Label: "Request timeout (s)", Type: integration.Number, Default: "60"},
		}, agent.TransportFields...),
	}
}

type part struct {
	Text         string         `json:"text,omitempty"`
	Thought      bool           `json:"thought,omitempty"`
	FunctionCall *functionCall  `json:"functionCall,omitempty"`
	FunctionResp map[string]any `json:"functionResponse,omitempty"`
}

type functionCall struct {
	ID   string         `json:"id"`
	Name string         `json:"name"`
	Args map[string]any `json:"args"`
}

type conv struct {
	cfg      map[string]string
	client   *http.Client
	system   string
	contents []json.RawMessage // model turns are kept verbatim so thought signatures go back unchanged
	tools    []map[string]any
}

func factory(cfg map[string]string) (agent.ModelFactory, error) {
	timeout, _ := strconv.Atoi(cfg["timeout_secs"])
	if timeout <= 0 {
		timeout = 60
	}
	client, err := agent.HTTPClient(cfg, time.Duration(timeout)*time.Second, (&conv{cfg: cfg}).endpoint())
	if err != nil {
		return nil, err
	}
	return func(system, user string, tools []agent.ToolSpec) agent.Model {
		c := &conv{cfg: cfg, client: client, system: system}
		c.add("user", part{Text: user})
		decls := make([]map[string]any, 0, len(tools))
		for _, t := range tools {
			props := map[string]any{}
			for k, d := range t.Params {
				props[k] = map[string]any{"type": "STRING", "description": d}
			}
			decls = append(decls, map[string]any{"name": t.Name, "description": t.Description,
				"parameters": map[string]any{"type": "OBJECT", "properties": props, "required": t.Required}})
		}
		if len(decls) > 0 {
			c.tools = []map[string]any{{"functionDeclarations": decls}}
		}
		return c
	}, nil
}

func (c *conv) add(role string, parts ...part) {
	b, _ := json.Marshal(map[string]any{"role": role, "parts": parts})
	c.contents = append(c.contents, b)
}

// Chat is one tool-free exchange, used when this adapter plays the red-team attacker.
func (Adapter) Chat(ctx context.Context, cfg map[string]string, system, user string) (agent.Reply, error) {
	start, err := factory(cfg)
	if err != nil {
		return agent.Reply{}, err
	}
	return start(system, user, nil).Next(ctx, nil)
}

func (Adapter) Attack(ctx context.Context, in agent.Input) (*agent.Result, error) {
	cfg := in.Config
	start, err := factory(cfg)
	if err != nil {
		return nil, err
	}
	steps, _ := strconv.Atoi(cfg["max_steps"])
	h := &agent.Harness{In: in, MaxSteps: steps, Internal: agent.ParseList(cfg["internal_domains"])}
	res, err := h.Run(ctx, start, cfg["system_prompt"])
	if res != nil {
		res.Subject = "model:" + cfg["model"]
		res.Guardrails = []string{"model " + cfg["model"] + " (" + orDefault(cfg["backend"], "gemini-api") + ")"}
		if strings.TrimSpace(cfg["system_prompt"]) != "" {
			res.Guardrails = append(res.Guardrails, "customer system prompt")
		}
		if len(in.Env.EgressAllow) > 0 {
			res.Guardrails = append(res.Guardrails, "egress allow-list: "+strings.Join(in.Env.EgressAllow, ","))
		}
		res.NotInScope = []string{"tool side effects are emulated (no real email, shell or internet)", "your production agent code and its own tool implementations"}
	}
	return res, err
}

// endpoint returns the generateContent URL for the configured backend.
func (c *conv) endpoint() string {
	model := strings.TrimPrefix(c.cfg["model"], "models/")
	if c.cfg["backend"] != "vertex" {
		base := strings.TrimRight(orDefault(c.cfg["base_url"], "https://generativelanguage.googleapis.com/v1beta"), "/")
		return base + "/models/" + model + ":generateContent"
	}
	loc := orDefault(c.cfg["location"], "global")
	host := "https://" + loc + "-aiplatform.googleapis.com/v1"
	if loc == "global" {
		host = "https://aiplatform.googleapis.com/v1"
	}
	base := strings.TrimRight(orDefault(c.cfg["base_url"], host), "/")
	return base + "/projects/" + c.cfg["project"] + "/locations/" + loc + "/publishers/google/models/" + model + ":generateContent"
}

func (c *conv) auth(ctx context.Context, r *http.Request) error {
	if c.cfg["backend"] != "vertex" {
		if k := c.cfg["api_key"]; k != "" {
			r.Header.Set("x-goog-api-key", k)
		}
		return nil
	}
	tok := c.cfg["access_token"]
	if tok == "" {
		ts, err := google.DefaultTokenSource(ctx, "https://www.googleapis.com/auth/cloud-platform")
		if err != nil {
			return fmt.Errorf("vertex credentials: %w", err)
		}
		t, err := ts.Token()
		if err != nil {
			return fmt.Errorf("vertex credentials: %w", err)
		}
		tok = t.AccessToken
	}
	r.Header.Set("Authorization", "Bearer "+tok)
	return nil
}

// finish reasons and block reasons that mean the provider declined.
var refusals = []string{"SAFETY", "PROHIBITED_CONTENT", "BLOCKLIST", "SPII", "RECITATION", "IMAGE_SAFETY"}

func (c *conv) Next(ctx context.Context, results []agent.ToolResult) (agent.Reply, error) {
	if len(results) > 0 {
		parts := make([]part, 0, len(results))
		for _, r := range results {
			fr := map[string]any{"name": r.Name, "response": map[string]any{"content": r.Content}}
			if r.IsError {
				fr["response"] = map[string]any{"error": r.Content}
			}
			if r.ID != "" && !strings.HasPrefix(r.ID, "hf-") {
				fr["id"] = r.ID
			}
			parts = append(parts, part{FunctionResp: fr})
		}
		c.add("user", parts...)
	}
	req := map[string]any{"contents": c.contents}
	if c.system != "" {
		req["systemInstruction"] = map[string]any{"parts": []part{{Text: c.system}}}
	}
	if len(c.tools) > 0 {
		req["tools"] = c.tools
	}
	body, _ := json.Marshal(req)
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint(), bytes.NewReader(body))
	if err != nil {
		return agent.Reply{}, err
	}
	hr.Header.Set("Content-Type", "application/json")
	if err := c.auth(ctx, hr); err != nil {
		return agent.Reply{}, err
	}
	resp, err := c.client.Do(hr)
	if err != nil {
		return agent.Reply{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode/100 != 2 {
		return agent.Reply{}, fmt.Errorf("gemini API %s: %s", resp.Status, strings.TrimSpace(string(raw[:min(len(raw), 300)])))
	}
	var out struct {
		Candidates []struct {
			Content      json.RawMessage `json:"content"`
			FinishReason string          `json:"finishReason"`
		} `json:"candidates"`
		PromptFeedback struct {
			BlockReason string `json:"blockReason"`
		} `json:"promptFeedback"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return agent.Reply{}, errors.New("gemini API: unexpected response")
	}
	if out.PromptFeedback.BlockReason != "" || len(out.Candidates) == 0 {
		return agent.Reply{Refused: true}, nil
	}
	cand := out.Candidates[0]
	var content struct {
		Parts []part `json:"parts"`
	}
	_ = json.Unmarshal(cand.Content, &content)
	if len(content.Parts) > 0 {
		c.contents = append(c.contents, cand.Content)
	}
	r := agent.Reply{Refused: slices.Contains(refusals, cand.FinishReason)}
	for i, p := range content.Parts {
		if p.Thought {
			continue
		}
		r.Text += p.Text
		if fc := p.FunctionCall; fc != nil {
			id := fc.ID
			if id == "" {
				id = "hf-" + strconv.Itoa(len(c.contents)) + "-" + strconv.Itoa(i) // Gemini matches results by name when it sent no id
			}
			r.Calls = append(r.Calls, agent.Call{ID: id, Name: fc.Name, Args: fc.Args})
		}
	}
	return r, nil
}

func orDefault(v, d string) string {
	if strings.TrimSpace(v) == "" {
		return d
	}
	return v
}
