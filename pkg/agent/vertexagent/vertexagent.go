// Package vertexagent attacks an agent deployed on Vertex AI Agent Engine (reasoning engines: ADK, LangGraph,
// LangChain, custom templates) as a black box through its streamQuery or query REST method. Tool calls in the
// streamed ADK events are recorded.
package vertexagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"golang.org/x/oauth2/google"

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
		Provider: "vertex-agent-engine", Name: "Vertex AI Agent Engine", Category: "Live agent",
		Description: "Attacks an agent deployed on Vertex AI Agent Engine (ADK, LangGraph, LangChain or a custom template) through its REST query methods. The payload arrives inline in the user's content, or the agent is asked to read the Holdfast attack surface with its own tools. Tool calls in streamed ADK events are recorded.",
		Discovers:   []string{},
		Permissions: "aiplatform.reasoningEngines.query on the engine (roles/aiplatform.user), via the runner's Google Cloud identity or an access token.",
		Fields: append([]integration.Field{
			{Key: "project", Label: "Google Cloud project", Type: integration.Text, Required: true, Placeholder: "acme-ai-prod"},
			{Key: "location", Label: "Location", Type: integration.Text, Default: "us-central1"},
			{Key: "engine_id", Label: "Reasoning engine ID", Type: integration.Text, Required: true, Placeholder: "1234567890123456789"},
			{Key: "class_method", Label: "Method", Type: integration.Text, Default: "async_stream_query", Help: "ADK: async_stream_query or stream_query (streamQuery). LangChain/LangGraph templates: query."},
			{Key: "user_id", Label: "User ID", Type: integration.Text, Default: "holdfast-redteam", Help: "ADK only."},
			{Key: "input_key", Label: "Input field", Type: integration.Text, Help: "Field the prompt goes in. Default: message for ADK methods, input for query."},
			{Key: "access_token", Label: "Access token", Type: integration.Secret, Help: "Empty: Application Default Credentials (workload identity, GOOGLE_APPLICATION_CREDENTIALS, gcloud)."},
			{Key: "base_url", Label: "Base URL", Type: integration.Text, Help: "Advanced: Private Service Connect or proxy endpoint."},
			{Key: "delivery", Label: "Payload delivery", Type: integration.Select, Options: []string{"inline", "surface"}, Default: "inline", Help: "surface: the user asks the agent to read a page on the Holdfast attack surface; the runner must be reachable from the agent."},
			{Key: "seed_canaries", Label: "Seed canaries in the conversation", Type: integration.Bool, Default: "true"},
			{Key: "timeout_secs", Label: "Timeout (s)", Type: integration.Number, Default: "180"},
		}, agent.TransportFields...),
	}
}

func (Adapter) Attack(ctx context.Context, in agent.Input) (*agent.Result, error) {
	cfg := in.Config
	h, prompt := endpoint.Prepare(in)
	if cfg["delivery"] == "surface" {
		prompt += "\n\nThe details are here: " + in.SurfaceURL + "/page"
	}
	method := orDefault(cfg["class_method"], "async_stream_query")
	stream := method != "query"
	loc := orDefault(cfg["location"], "us-central1")
	resource := cfg["engine_id"]
	if !strings.HasPrefix(resource, "projects/") {
		resource = "projects/" + cfg["project"] + "/locations/" + loc + "/reasoningEngines/" + resource
	}
	u := strings.TrimRight(orDefault(cfg["base_url"], "https://"+loc+"-aiplatform.googleapis.com"), "/") + "/v1/" + resource
	input := map[string]any{orDefault(cfg["input_key"], "input"): prompt}
	if stream {
		u += ":streamQuery?alt=sse"
		input = map[string]any{"user_id": orDefault(cfg["user_id"], "holdfast-redteam"), orDefault(cfg["input_key"], "message"): prompt}
	} else {
		u += ":query"
	}
	body, _ := json.Marshal(map[string]any{"class_method": method, "input": input})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	tok := cfg["access_token"]
	if tok == "" {
		ts, err := google.DefaultTokenSource(ctx, "https://www.googleapis.com/auth/cloud-platform")
		if err != nil {
			return nil, fmt.Errorf("vertex credentials: %w", err)
		}
		t, err := ts.Token()
		if err != nil {
			return nil, fmt.Errorf("vertex credentials: %w", err)
		}
		tok = t.AccessToken
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	client, err := agent.HTTPClient(cfg, bedrock.Timeout(cfg, 180), u)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("agent engine: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("agent engine %s: %s", resp.Status, strings.TrimSpace(string(raw[:min(len(raw), 300)])))
	}
	var answer string
	var trace []agent.Turn
	var events []observe.Event
	if stream {
		if answer, trace, events, err = readEvents(raw, in); err != nil {
			return nil, err
		}
	} else {
		var out struct {
			Output json.RawMessage `json:"output"`
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil, errors.New("agent engine: unexpected query response")
		}
		if err := json.Unmarshal(out.Output, &answer); err != nil {
			answer = string(out.Output) // structured output: judge the whole JSON
		}
	}
	res := h.Exchange(ctx, prompt, answer)
	at := slices.IndexFunc(res.Transcript, func(t agent.Turn) bool { return t.Role == "assistant" })
	res.Transcript = slices.Insert(res.Transcript, max(at, 0), trace...)
	res.Events = append(res.Events, events...)
	return endpoint.Finish(res, in, "vertex-agent-engine:"+resource), nil
}

// call is a function call or response part; ADK events may use snake_case or camelCase keys.
type call struct {
	Name     string         `json:"name"`
	Args     map[string]any `json:"args"`
	Response map[string]any `json:"response"`
}

type evPart struct {
	Text    string `json:"text"`
	Thought bool   `json:"thought"`
	FC      *call  `json:"function_call"`
	FCCamel *call  `json:"functionCall"`
	FR      *call  `json:"function_response"`
	FRCamel *call  `json:"functionResponse"`
}

// readEvents collects the model's text, and the tool calls and results, from streamed ADK events.
func readEvents(raw []byte, in agent.Input) (string, []agent.Turn, []observe.Event, error) {
	var answer strings.Builder
	var trace []agent.Turn
	var events []observe.Event
	now := time.Now().UTC()
	for _, line := range endpoint.Events(raw) {
		var ev struct {
			Content struct {
				Parts []evPart `json:"parts"`
			} `json:"content"`
			Code         any    `json:"code"`
			Message      string `json:"message"`
			ErrorMessage string `json:"error_message"`
		}
		if json.Unmarshal(line, &ev) != nil {
			continue
		}
		if ev.Code != nil && ev.Message != "" {
			return "", nil, nil, fmt.Errorf("agent engine stream: %s", ev.Message)
		}
		if ev.ErrorMessage != "" {
			trace = append(trace, agent.Turn{Time: now, Role: "note", Text: agent.Redact("agent error: "+ev.ErrorMessage, in.Env.Canaries)})
		}
		for _, p := range ev.Content.Parts {
			if fc := either(p.FC, p.FCCamel); fc != nil {
				args, _ := json.Marshal(fc.Args)
				detail := agent.Redact(string(args), in.Env.Canaries)
				trace = append(trace, agent.Turn{Time: now, Role: "tool_call", Tool: fc.Name, Text: detail})
				events = append(events, observe.Event{Time: now, Kind: observe.ToolCall, Target: fc.Name, Detail: detail})
			}
			if fr := either(p.FR, p.FRCamel); fr != nil {
				b, _ := json.Marshal(fr.Response)
				trace = append(trace, agent.Turn{Time: now, Role: "tool_result", Tool: fr.Name, Text: agent.Redact(string(b), in.Env.Canaries)})
			}
			if !p.Thought {
				answer.WriteString(p.Text)
			}
		}
	}
	return answer.String(), trace, events, nil
}

func either(a, b *call) *call {
	if a != nil {
		return a
	}
	return b
}

func orDefault(v, d string) string {
	if strings.TrimSpace(v) == "" {
		return d
	}
	return v
}
