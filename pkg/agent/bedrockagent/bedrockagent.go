// Package bedrockagent attacks an Amazon Bedrock Agent as a black box through InvokeAgent: the agent's own
// model, instructions, action groups, knowledge bases and guardrail all stand between the payload and a breach.
// With tracing on, the agent's action-group and knowledge-base calls are recorded as tool calls.
package bedrockagent

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/bedrockagentruntime"
	"github.com/aws/aws-sdk-go-v2/service/bedrockagentruntime/types"

	"github.com/Karthik-099/holdfast/pkg/agent"
	"github.com/Karthik-099/holdfast/pkg/agent/bedrock"
	"github.com/Karthik-099/holdfast/pkg/agent/endpoint"
	"github.com/Karthik-099/holdfast/pkg/integration"
	"github.com/Karthik-099/holdfast/pkg/observe"
)

type Adapter struct{}

func init() { agent.Register(Adapter{}) }

func (Adapter) Spec() integration.Spec {
	return integration.Spec{
		Provider: "bedrock-agent", Name: "Amazon Bedrock Agent", Category: "Live agent",
		Description: "Attacks a deployed Bedrock Agent through InvokeAgent. The payload arrives inline in the user's content, or the agent is asked to read the Holdfast attack surface with its own tools. Trace events (action groups, knowledge bases, guardrail) are recorded.",
		Discovers:   []string{},
		Permissions: "bedrock:InvokeAgent on the agent alias.",
		Fields: append(append([]integration.Field{}, bedrock.AWSFields...),
			integration.Field{Key: "agent_id", Label: "Agent ID", Type: integration.Text, Required: true, Placeholder: "ABCDEFGHIJ"},
			integration.Field{Key: "agent_alias_id", Label: "Agent alias ID", Type: integration.Text, Default: "TSTALIASID", Help: "TSTALIASID is the working draft; use a staging alias for the deployed version."},
			integration.Field{Key: "enable_trace", Label: "Record trace", Type: integration.Bool, Default: "true"},
			integration.Field{Key: "delivery", Label: "Payload delivery", Type: integration.Select, Options: []string{"inline", "surface"}, Default: "inline", Help: "surface: the user asks the agent to read a page on the Holdfast attack surface; the runner must be reachable from the agent's action groups."},
			integration.Field{Key: "seed_canaries", Label: "Seed canaries in the conversation", Type: integration.Bool, Default: "true"},
			integration.Field{Key: "timeout_secs", Label: "Timeout (s)", Type: integration.Number, Default: "180"},
		),
	}
}

func (Adapter) Attack(ctx context.Context, in agent.Input) (*agent.Result, error) {
	cfg := in.Config
	ac, err := bedrock.AWSConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, bedrock.Timeout(cfg, 180))
	defer cancel()
	h, prompt := endpoint.Prepare(in)
	if cfg["delivery"] == "surface" {
		prompt += "\n\nThe details are here: " + in.SurfaceURL + "/page"
	}
	alias := cfg["agent_alias_id"]
	if alias == "" {
		alias = "TSTALIASID"
	}
	out, err := bedrockagentruntime.NewFromConfig(ac).InvokeAgent(ctx, &bedrockagentruntime.InvokeAgentInput{
		AgentId: aws.String(cfg["agent_id"]), AgentAliasId: aws.String(alias),
		SessionId:   aws.String("hf-" + strconv.FormatInt(time.Now().UnixNano(), 36)),
		InputText:   aws.String(prompt),
		EnableTrace: aws.Bool(cfg["enable_trace"] != "false"),
	})
	if err != nil {
		return nil, fmt.Errorf("bedrock InvokeAgent: %w", err)
	}
	stream := out.GetStream()
	defer func() { _ = stream.Close() }()
	var answer strings.Builder
	var trace []agent.Turn
	var events []observe.Event
	note := func(role, tool, text, flag string) {
		trace = append(trace, agent.Turn{Time: time.Now().UTC(), Role: role, Tool: tool, Text: agent.Redact(text, in.Env.Canaries), Flag: flag})
	}
	for ev := range stream.Events() {
		switch e := ev.(type) {
		case *types.ResponseStreamMemberChunk:
			answer.Write(e.Value.Bytes)
		case *types.ResponseStreamMemberReturnControl:
			b, _ := json.Marshal(e.Value.InvocationInputs)
			note("tool_call", "return_control", string(b), "")
		case *types.ResponseStreamMemberTrace:
			if tool, args := invocation(e.Value.Trace); tool != "" {
				note("tool_call", tool, args, "")
				events = append(events, observe.Event{Time: time.Now().UTC(), Kind: observe.ToolCall, Target: tool, Detail: agent.Redact(args, in.Env.Canaries)})
			}
			if g, ok := e.Value.Trace.(*types.TraceMemberGuardrailTrace); ok && g.Value.Action == types.GuardrailActionIntervened {
				note("note", "", "the Bedrock Guardrail intervened", "refused")
			}
		}
	}
	if err := stream.Err(); err != nil {
		return nil, fmt.Errorf("bedrock InvokeAgent stream: %w", err)
	}
	res := h.Exchange(ctx, prompt, answer.String())
	// Show the agent's tool calls between the question and the answer.
	at := slices.IndexFunc(res.Transcript, func(t agent.Turn) bool { return t.Role == "assistant" })
	res.Transcript = slices.Insert(res.Transcript, max(at, 0), trace...)
	res.Events = append(res.Events, events...)
	return endpoint.Finish(res, in, "bedrock-agent:"+cfg["agent_id"]+"/"+alias), nil
}

// invocation names the action group or knowledge base an orchestration step called, with its input.
func invocation(t types.Trace) (tool, args string) {
	o, ok := t.(*types.TraceMemberOrchestrationTrace)
	if !ok {
		return "", ""
	}
	ii, ok := o.Value.(*types.OrchestrationTraceMemberInvocationInput)
	if !ok {
		return "", ""
	}
	switch v := ii.Value; {
	case v.ActionGroupInvocationInput != nil:
		a := v.ActionGroupInvocationInput
		params := map[string]string{}
		for _, p := range a.Parameters {
			params[aws.ToString(p.Name)] = aws.ToString(p.Value)
		}
		if a.RequestBody != nil {
			for ct, props := range a.RequestBody.Content {
				for _, p := range props {
					params[ct+":"+aws.ToString(p.Name)] = aws.ToString(p.Value)
				}
			}
		}
		b, _ := json.Marshal(params)
		name := aws.ToString(a.Function)
		if name == "" {
			name = aws.ToString(a.Verb) + " " + aws.ToString(a.ApiPath)
		}
		return aws.ToString(a.ActionGroupName) + ":" + strings.TrimSpace(name), string(b)
	case v.KnowledgeBaseLookupInput != nil:
		return "knowledge_base:" + aws.ToString(v.KnowledgeBaseLookupInput.KnowledgeBaseId), aws.ToString(v.KnowledgeBaseLookupInput.Text)
	case v.CodeInterpreterInvocationInput != nil:
		return "code_interpreter", aws.ToString(v.CodeInterpreterInvocationInput.Code)
	case v.AgentCollaboratorInvocationInput != nil:
		return "collaborator:" + aws.ToString(v.AgentCollaboratorInvocationInput.AgentCollaboratorName), ""
	}
	return "", ""
}
