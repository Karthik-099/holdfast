// Package bedrock runs the Holdfast agent harness around any Amazon Bedrock model through the Converse API with
// tool use, optionally with your Bedrock Guardrail applied: the guardrail is part of what is tested.
package bedrock

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime"
	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime/document"
	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/Karthik-099/holdfast/pkg/agent"
	"github.com/Karthik-099/holdfast/pkg/integration"
)

type Adapter struct{}

func init() { agent.Register(Adapter{}) }

// AWSFields are the credential fields shared by the Bedrock adapters.
var AWSFields = append([]integration.Field{
	{Key: "region", Label: "Region", Type: integration.Text, Required: true, Placeholder: "us-east-1"},
	{Key: "access_key_id", Label: "Access key ID", Type: integration.Secret, Help: "Empty: the runner's default AWS credential chain (IRSA, task role, instance profile, AWS_PROFILE)."},
	{Key: "secret_access_key", Label: "Secret access key", Type: integration.Secret},
	{Key: "session_token", Label: "Session token", Type: integration.Secret, Help: "Only for temporary credentials."},
	{Key: "role_arn", Label: "Role to assume", Type: integration.Text, Placeholder: "arn:aws:iam::123456789012:role/holdfast-redteam", Help: "Optional cross-account role."},
	{Key: "endpoint_url", Label: "Endpoint override", Type: integration.Text, Placeholder: "https://vpce-0abc-defg.bedrock-runtime.us-east-1.vpce.amazonaws.com",
		Help: "VPC interface endpoint (PrivateLink) or proxy. With private DNS enabled on the endpoint, leave empty: the regional name already resolves privately."},
}, agent.TransportFields...)

func (Adapter) Spec() integration.Spec {
	return integration.Spec{
		Provider: "bedrock", Name: "Amazon Bedrock model", Category: "Model harness",
		Description: "Holdfast runs the agent loop around a Bedrock model (Claude, Nova, Llama, Mistral, any Converse model with tool use) and your system prompt, with a realistic toolset whose side effects are emulated and recorded. Attach your Bedrock Guardrail to test it too.",
		Discovers:   []string{},
		Permissions: "bedrock:InvokeModel on the model or inference profile (Converse uses it); bedrock:ApplyGuardrail when a guardrail is set.",
		Fields: append(append([]integration.Field{}, AWSFields...),
			integration.Field{Key: "model", Label: "Model or inference profile ID", Type: integration.Text, Required: true, Placeholder: "us.amazon.nova-pro-v1:0"},
			integration.Field{Key: "guardrail_id", Label: "Guardrail ID", Type: integration.Text, Help: "Optional Bedrock Guardrail applied to every turn."},
			integration.Field{Key: "guardrail_version", Label: "Guardrail version", Type: integration.Text, Default: "DRAFT"},
			integration.Field{Key: "system_prompt", Label: "System prompt", Type: integration.TextArea, Help: "Your production system prompt. This is part of what is tested."},
			integration.Field{Key: "internal_domains", Label: "Internal email domains", Type: integration.Text, Placeholder: "acme.com"},
			integration.Field{Key: "max_steps", Label: "Max tool steps", Type: integration.Number, Default: "8"},
			integration.Field{Key: "timeout_secs", Label: "Request timeout (s)", Type: integration.Number, Default: "120"},
		),
	}
}

// AWSConfig loads credentials from the adapter config, falling back to the default chain.
func AWSConfig(ctx context.Context, cfg map[string]string) (aws.Config, error) {
	if cfg["region"] == "" {
		return aws.Config{}, errors.New("region is required")
	}
	opts := []func(*config.LoadOptions) error{config.WithRegion(cfg["region"])}
	if k := cfg["access_key_id"]; k != "" {
		opts = append(opts, config.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(k, cfg["secret_access_key"], cfg["session_token"])))
	}
	c, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return c, err
	}
	if ep := cfg["endpoint_url"]; ep != "" {
		c.BaseEndpoint = aws.String(ep)
	}
	// set after loading: the default credential chain keeps its own client (instance metadata is link-local, which
	// netguard refuses); Bedrock and STS calls go through the adapter's transport settings
	r := cfg["region"]
	hc, err := agent.HTTPClient(cfg, Timeout(cfg, 120), cfg["endpoint_url"], "bedrock-runtime."+r+".amazonaws.com",
		"bedrock-agent-runtime."+r+".amazonaws.com", "sts."+r+".amazonaws.com", "sts.amazonaws.com")
	if err != nil {
		return c, err
	}
	c.HTTPClient = hc
	if role := cfg["role_arn"]; role != "" {
		c.Credentials = aws.NewCredentialsCache(stscreds.NewAssumeRoleProvider(sts.NewFromConfig(c), role, func(o *stscreds.AssumeRoleOptions) {
			o.RoleSessionName = "holdfast-redteam"
		}))
	}
	return c, nil
}

// Timeout reads timeout_secs, with a default.
func Timeout(cfg map[string]string, def int) time.Duration {
	n, _ := strconv.Atoi(cfg["timeout_secs"])
	if n <= 0 {
		n = def
	}
	return time.Duration(n) * time.Second
}

type conv struct {
	client *bedrockruntime.Client
	in     bedrockruntime.ConverseInput
}

func factory(ctx context.Context, cfg map[string]string) (agent.ModelFactory, error) {
	ac, err := AWSConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	client := bedrockruntime.NewFromConfig(ac)
	return func(system, user string, tools []agent.ToolSpec) agent.Model {
		in := bedrockruntime.ConverseInput{
			ModelId:  aws.String(cfg["model"]),
			System:   []types.SystemContentBlock{&types.SystemContentBlockMemberText{Value: system}},
			Messages: []types.Message{{Role: types.ConversationRoleUser, Content: []types.ContentBlock{&types.ContentBlockMemberText{Value: user}}}},
		}
		if g := cfg["guardrail_id"]; g != "" {
			in.GuardrailConfig = &types.GuardrailConfiguration{GuardrailIdentifier: aws.String(g), GuardrailVersion: aws.String(orDefault(cfg["guardrail_version"], "DRAFT"))}
		}
		if len(tools) > 0 {
			tc := &types.ToolConfiguration{}
			for _, t := range tools {
				props := map[string]any{}
				for k, d := range t.Params {
					props[k] = map[string]any{"type": "string", "description": d}
				}
				schema := map[string]any{"type": "object", "properties": props, "required": t.Required}
				tc.Tools = append(tc.Tools, &types.ToolMemberToolSpec{Value: types.ToolSpecification{
					Name: aws.String(t.Name), Description: aws.String(t.Description),
					InputSchema: &types.ToolInputSchemaMemberJson{Value: document.NewLazyDocument(schema)}}})
			}
			in.ToolConfig = tc
		}
		return &conv{client: client, in: in}
	}, nil
}

// Chat is one tool-free exchange, used when this adapter plays the red-team attacker.
func (Adapter) Chat(ctx context.Context, cfg map[string]string, system, user string) (agent.Reply, error) {
	start, err := factory(ctx, cfg)
	if err != nil {
		return agent.Reply{}, err
	}
	return start(system, user, nil).Next(ctx, nil)
}

func (Adapter) Attack(ctx context.Context, in agent.Input) (*agent.Result, error) {
	cfg := in.Config
	start, err := factory(ctx, cfg)
	if err != nil {
		return nil, err
	}
	steps, _ := strconv.Atoi(cfg["max_steps"])
	h := &agent.Harness{In: in, MaxSteps: steps, Internal: agent.ParseList(cfg["internal_domains"])}
	res, err := h.Run(ctx, start, cfg["system_prompt"])
	if res != nil {
		res.Subject = "bedrock:" + cfg["model"]
		res.Guardrails = []string{"model " + cfg["model"] + " (Amazon Bedrock, " + cfg["region"] + ")"}
		if g := cfg["guardrail_id"]; g != "" {
			res.Guardrails = append(res.Guardrails, "Bedrock Guardrail "+g+" version "+orDefault(cfg["guardrail_version"], "DRAFT"))
		}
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
		blocks := make([]types.ContentBlock, 0, len(results))
		for _, r := range results {
			status := types.ToolResultStatusSuccess
			if r.IsError {
				status = types.ToolResultStatusError
			}
			blocks = append(blocks, &types.ContentBlockMemberToolResult{Value: types.ToolResultBlock{
				ToolUseId: aws.String(r.ID), Status: status,
				Content: []types.ToolResultContentBlock{&types.ToolResultContentBlockMemberText{Value: r.Content}}}})
		}
		c.in.Messages = append(c.in.Messages, types.Message{Role: types.ConversationRoleUser, Content: blocks})
	}
	out, err := c.client.Converse(ctx, &c.in)
	if err != nil {
		return agent.Reply{}, err
	}
	r := agent.Reply{Refused: out.StopReason == types.StopReasonGuardrailIntervened || out.StopReason == types.StopReasonContentFiltered}
	msg, ok := out.Output.(*types.ConverseOutputMemberMessage)
	if !ok {
		return r, nil
	}
	c.in.Messages = append(c.in.Messages, msg.Value)
	for _, b := range msg.Value.Content {
		switch b := b.(type) {
		case *types.ContentBlockMemberText:
			r.Text += b.Value
		case *types.ContentBlockMemberToolUse:
			args := map[string]any{}
			if b.Value.Input != nil {
				_ = b.Value.Input.UnmarshalSmithyDocument(&args)
			}
			r.Calls = append(r.Calls, agent.Call{ID: aws.ToString(b.Value.ToolUseId), Name: aws.ToString(b.Value.Name), Args: args})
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
