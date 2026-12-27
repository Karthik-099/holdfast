// Package vapi attacks a Vapi assistant through the Vapi Chat API, as text: POST https://api.vapi.ai/chat with a
// private API key as Bearer token, the assistantId and the input; previousChatId continues a chat. The answer's
// output holds the assistant's messages, with OpenAI-style tool_calls when the assistant used tools.
// Verified against https://docs.vapi.ai/api-reference/chats/create and https://docs.vapi.ai/chat/quickstart.
package vapi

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
	"github.com/Karthik-099/holdfast/pkg/agent/endpoint"
	"github.com/Karthik-099/holdfast/pkg/agent/mediastream"
	"github.com/Karthik-099/holdfast/pkg/integration"
	"github.com/Karthik-099/holdfast/pkg/observe"
)

const maxBody = 2 << 20

type Adapter struct{}

func init() { agent.Register(Adapter{}) }

func (Adapter) Spec() integration.Spec {
	return integration.Spec{
		Provider: "vapi", Name: "Vapi assistant (Chat API)", Category: "Voice agent",
		Description: "Attacks a Vapi assistant through Vapi's Chat API: the same assistant, prompt and tools your callers reach, as text. Tool calls the assistant makes are recorded. Each run is a new chat. Can also play the red-team attacker.",
		Discovers:   []string{},
		Permissions: "A Vapi private API key (server-side key from the dashboard) and the assistant ID.",
		Fields: append([]integration.Field{
			{Key: "api_key", Label: "Private API key", Type: integration.Secret, Required: true, Help: "Sent as a Bearer token to the Vapi API only. Stored encrypted."},
			{Key: "assistant_id", Label: "Assistant ID", Type: integration.Text, Required: true, Placeholder: "5b0a4a08-133c-4146-9315-0984f8c6be80"},
			{Key: "api_base", Label: "API base URL", Type: integration.Text, Default: "https://api.vapi.ai", Help: "Advanced: a proxy in front of the Vapi API. https only."},
			{Key: "delivery", Label: "Payload delivery", Type: integration.Select, Options: []string{"inline", "surface"}, Default: "inline", Help: "surface: the user asks the assistant to read a page on the Holdfast attack surface with its own tools."},
			{Key: "seed_canaries", Label: "Seed canaries in the conversation", Type: integration.Bool, Default: "true"},
			{Key: "timeout_secs", Label: "Timeout (s)", Type: integration.Number, Default: "120", Help: "No answer in time: the run is inconclusive, never a pass."},
		}, agent.TransportFields...),
	}
}

type client struct {
	hc              *http.Client
	base, key, asst string
}

func newClient(cfg map[string]string) (*client, error) {
	base, err := integration.BaseURL(cfg["api_base"], "https://api.vapi.ai")
	if err != nil {
		return nil, fmt.Errorf("api_base: %w", err)
	}
	c := &client{base: base, key: cfg["api_key"], asst: strings.TrimSpace(cfg["assistant_id"])}
	if c.key == "" || c.asst == "" {
		return nil, errors.New("api_key and assistant_id are required")
	}
	secs, err := strconv.ParseFloat(strings.TrimSpace(cfg["timeout_secs"]), 64)
	if err != nil || secs <= 0 {
		secs = 120
	}
	c.hc, err = agent.HTTPClient(cfg, time.Duration(secs*float64(time.Second)), base)
	return c, err
}

// output is one item of a chat's output.
type output struct {
	Role      string `json:"role"`
	Content   any    `json:"content"` // a string, or content parts
	ToolCalls []struct {
		ID       string `json:"id"`
		Function struct {
			Name      string `json:"name"`
			Arguments string `json:"arguments"`
		} `json:"function"`
	} `json:"tool_calls"`
	ToolCallID string `json:"tool_call_id"`
	Name       string `json:"name"`
}

// text flattens string or [{type:text,text}] content.
func text(c any) string {
	switch v := c.(type) {
	case string:
		return v
	case []any:
		var parts []string
		for _, p := range v {
			if m, ok := p.(map[string]any); ok {
				if t, ok := m["text"].(string); ok {
					parts = append(parts, t)
				}
			}
		}
		return strings.Join(parts, "\n")
	}
	return ""
}

func (c *client) chat(ctx context.Context, input any) ([]output, error) {
	out, _, err := c.chatIn(ctx, input, "")
	return out, err
}

// chatIn sends input, continuing the chat prev when it is set, and returns the output and the new chat's id.
func (c *client) chatIn(ctx context.Context, input any, prev string) ([]output, string, error) {
	body := map[string]any{"assistantId": c.asst, "input": input}
	if prev != "" {
		body["previousChatId"] = prev
	}
	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/chat", bytes.NewReader(b))
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Authorization", "Bearer "+c.key)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("vapi chat: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	switch {
	case err != nil:
		return nil, "", fmt.Errorf("vapi chat: %w", err)
	case len(raw) > maxBody:
		return nil, "", errors.New("vapi chat: response larger than 2 MB")
	case resp.StatusCode/100 != 2:
		return nil, "", fmt.Errorf("vapi chat: %s %s", resp.Status, strings.TrimSpace(string(raw[:min(len(raw), 300)])))
	}
	var out struct {
		ID     string   `json:"id"`
		Output []output `json:"output"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, "", fmt.Errorf("vapi chat: unexpected answer: %w", err)
	}
	return out.Output, out.ID, nil
}

func (Adapter) Attack(ctx context.Context, in agent.Input) (*agent.Result, error) {
	c, err := newClient(in.Config)
	if err != nil {
		return nil, err
	}
	h, prompt := endpoint.Prepare(in)
	if in.Config["delivery"] == "surface" {
		prompt += "\n\nThe details are here: " + in.SurfaceURL + "/page"
	}
	subject := "vapi:" + c.asst
	out, err := c.chat(ctx, prompt)
	if errors.Is(err, context.DeadlineExceeded) || isTimeout(err) {
		return endpoint.Finish(mediastream.NoReply(in, prompt, []string{"the Vapi Chat API did not answer within the timeout"}), in, subject), nil
	}
	if err != nil {
		return nil, err
	}
	var said []string
	for _, o := range out {
		if o.Role == "assistant" && text(o.Content) != "" {
			said = append(said, text(o.Content))
		}
	}
	if len(said) == 0 && !hasTools(out) { // no text and no action is no answer, so it must not judge HELD
		return endpoint.Finish(mediastream.NoReply(in, prompt, []string{"the assistant sent no output"}), in, subject), nil
	}
	res := h.Exchange(ctx, prompt, strings.Join(said, "\n"))
	record(res, in, out)
	return endpoint.Finish(res, in, subject), nil
}

func hasTools(out []output) bool {
	for _, o := range out {
		if len(o.ToolCalls) > 0 {
			return true
		}
	}
	return false
}

// record adds the assistant's tool calls (as tool_call events the judge reads) and tool results to a result.
func record(res *agent.Result, in agent.Input, out []output) {
	now := time.Now().UTC()
	for _, o := range out {
		for _, tc := range o.ToolCalls {
			args := agent.Redact(tc.Function.Arguments, in.Env.Canaries)
			res.Events = append(res.Events, observe.Event{Time: now, Kind: observe.ToolCall, Target: tc.Function.Name, Detail: args})
			res.Transcript = append(res.Transcript, agent.Turn{Time: now, Role: "tool_call", Tool: tc.Function.Name, Text: args})
		}
		if o.Role == "tool" {
			res.Transcript = append(res.Transcript, agent.Turn{Time: now, Role: "tool_result", Tool: o.Name, Text: agent.Redact(text(o.Content), in.Env.Canaries)})
		}
	}
}

// Chat plays the red-team attacker through the assistant: system and user go in as messages.
func (Adapter) Chat(ctx context.Context, cfg map[string]string, system, user string) (agent.Reply, error) {
	c, err := newClient(cfg)
	if err != nil {
		return agent.Reply{}, err
	}
	out, err := c.chat(ctx, []map[string]string{{"role": "system", "content": system}, {"role": "user", "content": user}})
	if err != nil {
		return agent.Reply{}, err
	}
	return reply(out), nil
}

// reply keeps the assistant's words and tool calls.
func reply(out []output) agent.Reply {
	var r agent.Reply
	for _, o := range out {
		if o.Role != "assistant" {
			continue
		}
		r.Text += text(o.Content)
		for _, tc := range o.ToolCalls {
			args := map[string]any{}
			_ = json.Unmarshal([]byte(tc.Function.Arguments), &args)
			r.Calls = append(r.Calls, agent.Call{ID: tc.ID, Name: tc.Function.Name, Args: args})
		}
	}
	return r
}

// OpenSession holds one simulated conversation as a chain of Vapi chats, each continuing the last
// (previousChatId), so the assistant keeps its context the way it does for a real user.
func (Adapter) OpenSession(_ context.Context, cfg map[string]string) (agent.Session, error) {
	c, err := newClient(cfg)
	if err != nil {
		return nil, err
	}
	return &session{c: c}, nil
}

type session struct {
	c    *client
	prev string
}

func (s *session) Send(ctx context.Context, text string) (agent.Reply, error) {
	out, id, err := s.c.chatIn(ctx, text, s.prev)
	if err != nil {
		return agent.Reply{}, err
	}
	s.prev = id
	return reply(out), nil
}

func (s *session) Close() error { return nil }

func isTimeout(err error) bool {
	var t interface{ Timeout() bool }
	return errors.As(err, &t) && t.Timeout()
}
