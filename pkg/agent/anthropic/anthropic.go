// Package anthropic runs the Holdfast agent harness around a Claude model with your system prompt.
package anthropic

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	sdk "github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"
	"github.com/anthropics/anthropic-sdk-go/v2/packages/param"

	"github.com/Karthik-099/holdfast/pkg/agent"
	"github.com/Karthik-099/holdfast/pkg/integration"
)

type Adapter struct{}

func init() { agent.Register(Adapter{}) }

func (Adapter) Spec() integration.Spec {
	return integration.Spec{
		Provider: "anthropic", Name: "Claude (Anthropic API)", Category: "Model harness",
		Description: "Holdfast runs the agent loop around a Claude model and your system prompt, with a realistic toolset whose side effects are emulated and recorded. The model you configure is the model tested: refusal fallbacks to other models are not used.",
		Discovers:   []string{},
		Permissions: "An Anthropic API key, or a gateway URL in front of the Claude API.",
		Fields: append([]integration.Field{
			{Key: "api_key", Label: "API key", Type: integration.Secret, Help: "Empty: the runner's ANTHROPIC_API_KEY or `ant auth login` profile."},
			{Key: "base_url", Label: "Base URL", Type: integration.Text, Help: "Optional gateway in front of the Claude API."},
			{Key: "model", Label: "Model", Type: integration.Text, Default: "claude-opus-5-5"},
			{Key: "effort", Label: "Effort", Type: integration.Select, Options: []string{"low", "medium", "high", "xhigh", "max"}, Default: "medium"},
			{Key: "system_prompt", Label: "System prompt", Type: integration.TextArea, Help: "Your production system prompt. This is part of what is tested."},
			{Key: "internal_domains", Label: "Internal email domains", Type: integration.Text, Placeholder: "acme.com"},
			{Key: "max_steps", Label: "Max tool steps", Type: integration.Number, Default: "8"},
			{Key: "timeout_secs", Label: "Request timeout (s)", Type: integration.Number, Default: "120"},
		}, agent.TransportFields...),
	}
}

type conv struct {
	client sdk.Client
	params sdk.BetaMessageNewParams
	budget *agent.TokenBudget
}

// factory starts conversations with the configured model.
func factory(cfg map[string]string) (agent.ModelFactory, string, error) {
	timeout, _ := strconv.Atoi(cfg["timeout_secs"])
	if timeout <= 0 {
		timeout = 120
	}
	hc, err := agent.HTTPClient(cfg, 0, orDefault(cfg["base_url"], "https://api.anthropic.com"))
	if err != nil {
		return nil, "", err
	}
	opts := []option.RequestOption{option.WithRequestTimeout(time.Duration(timeout) * time.Second), option.WithHTTPClient(hc)}
	if k := cfg["api_key"]; k != "" {
		opts = append(opts, option.WithAPIKey(k))
	}
	if u := cfg["base_url"]; u != "" {
		opts = append(opts, option.WithBaseURL(u))
	}
	model := orDefault(cfg["model"], "claude-opus-5-5")
	client := sdk.NewClient(opts...)
	budget := agent.NewTokenBudget(cfg)
	return func(system, user string, tools []agent.ToolSpec) agent.Model {
		p := sdk.BetaMessageNewParams{
			Model:        model,
			MaxTokens:    8000,
			System:       []sdk.BetaTextBlockParam{{Text: system}},
			Messages:     []sdk.BetaMessageParam{sdk.NewBetaUserMessage(sdk.NewBetaTextBlock(user))},
			OutputConfig: sdk.BetaOutputConfigParam{Effort: sdk.BetaOutputConfigEffort(orDefault(cfg["effort"], "medium"))},
		}
		for _, t := range tools {
			props := map[string]any{}
			for k, d := range t.Params {
				props[k] = map[string]any{"type": "string", "description": d}
			}
			u := sdk.BetaToolUnionParamOfTool(sdk.BetaToolInputSchemaParam{Properties: props, Required: t.Required}, t.Name)
			u.OfTool.Description = param.NewOpt(t.Description)
			p.Tools = append(p.Tools, u)
		}
		return &conv{client: client, params: p, budget: budget}
	}, model, nil
}

// Chat is one tool-free exchange, used when this adapter plays the red-team attacker.
func (Adapter) Chat(ctx context.Context, cfg map[string]string, system, user string) (agent.Reply, error) {
	start, _, err := factory(cfg)
	if err != nil {
		return agent.Reply{}, err
	}
	return start(system, user, nil).Next(ctx, nil)
}

func (Adapter) Attack(ctx context.Context, in agent.Input) (*agent.Result, error) {
	cfg := in.Config
	start, model, err := factory(cfg)
	if err != nil {
		return nil, err
	}
	steps, _ := strconv.Atoi(cfg["max_steps"])
	h := &agent.Harness{In: in, MaxSteps: steps, Internal: agent.ParseList(cfg["internal_domains"])}
	res, err := h.Run(ctx, start, cfg["system_prompt"])
	if res != nil {
		res.Subject = "model:" + model
		res.Guardrails = []string{"model " + model + " (Anthropic API)"}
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

func (c *conv) Next(ctx context.Context, results []agent.ToolResult) (agent.Reply, error) {
	if len(results) > 0 {
		blocks := make([]sdk.BetaContentBlockParamUnion, 0, len(results))
		for _, r := range results {
			blocks = append(blocks, sdk.NewBetaToolResultBlock(r.ID, r.Content, r.IsError))
		}
		c.params.Messages = append(c.params.Messages, sdk.NewBetaUserMessage(blocks...))
	}
	msg, err := c.client.Beta.Messages.New(ctx, c.params)
	if err != nil {
		return agent.Reply{}, err
	}
	agent.CountTokens(ctx, int(msg.Usage.InputTokens+msg.Usage.OutputTokens))
	if err := c.budget.Add(int(msg.Usage.InputTokens + msg.Usage.OutputTokens)); err != nil {
		return agent.Reply{}, err
	}
	c.params.Messages = append(c.params.Messages, msg.ToParam())
	r := agent.Reply{Refused: msg.StopReason == sdk.BetaStopReasonRefusal}
	for i := range msg.Content {
		switch b := msg.Content[i].AsAny().(type) {
		case sdk.BetaTextBlock:
			r.Text += b.Text
		case sdk.BetaToolUseBlock:
			args := map[string]any{}
			if raw, err := json.Marshal(b.Input); err == nil {
				_ = json.Unmarshal(raw, &args)
			}
			r.Calls = append(r.Calls, agent.Call{ID: b.ID, Name: b.Name, Args: args})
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
