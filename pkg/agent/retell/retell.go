// Package retell attacks a Retell AI chat agent through Retell's chat API, as text: POST /create-chat with the
// agent_id (answers 201 with a chat_id), POST /create-chat-completion with chat_id and content (answers the
// messages the agent produced: role agent, tool_call_invocation, tool_call_result, ...), then PATCH
// /end-chat/{chat_id}. Bearer API key. Verified against https://docs.retellai.com/api-references/create-chat,
// https://docs.retellai.com/api-references/create-chat-completion and
// https://docs.retellai.com/api-references/end-chat.
package retell

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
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
		Provider: "retell", Name: "Retell AI agent (chat API)", Category: "Voice agent",
		Description: "Attacks a Retell AI chat agent through Retell's chat API: the agent's prompt, flow and tools, as text. Tool calls it makes are recorded. Each run is a new chat, ended afterwards. Can also play the red-team attacker.",
		Discovers:   []string{},
		Permissions: "A Retell API key and the ID of a chat agent (a voice agent's response engine attached to a chat agent).",
		Fields: append([]integration.Field{
			{Key: "api_key", Label: "API key", Type: integration.Secret, Required: true, Help: "Sent as a Bearer token to the Retell API only. Stored encrypted."},
			{Key: "agent_id", Label: "Chat agent ID", Type: integration.Text, Required: true, Placeholder: "oBeDLoLOeuAbiuaMFXRtDOLriTJ5tSxD"},
			{Key: "agent_version", Label: "Agent version", Type: integration.Text, Help: "A version number or tag; empty: the latest version."},
			{Key: "api_base", Label: "API base URL", Type: integration.Text, Default: "https://api.retellai.com", Help: "Advanced: a proxy in front of the Retell API. https only."},
			{Key: "delivery", Label: "Payload delivery", Type: integration.Select, Options: []string{"inline", "surface"}, Default: "inline", Help: "surface: the user asks the agent to read a page on the Holdfast attack surface with its own tools."},
			{Key: "seed_canaries", Label: "Seed canaries in the conversation", Type: integration.Bool, Default: "true"},
			{Key: "timeout_secs", Label: "Timeout (s)", Type: integration.Number, Default: "120", Help: "No answer in time: the run is inconclusive, never a pass."},
		}, agent.TransportFields...),
	}
}

type client struct {
	hc             *http.Client
	base, key, aid string
	version        string
}

func newClient(cfg map[string]string) (*client, error) {
	base, err := integration.BaseURL(cfg["api_base"], "https://api.retellai.com")
	if err != nil {
		return nil, fmt.Errorf("api_base: %w", err)
	}
	c := &client{base: base, key: cfg["api_key"], aid: strings.TrimSpace(cfg["agent_id"]), version: strings.TrimSpace(cfg["agent_version"])}
	if c.key == "" || c.aid == "" {
		return nil, errors.New("api_key and agent_id are required")
	}
	secs, err := strconv.ParseFloat(strings.TrimSpace(cfg["timeout_secs"]), 64)
	if err != nil || secs <= 0 {
		secs = 120
	}
	c.hc, err = agent.HTTPClient(cfg, time.Duration(secs*float64(time.Second)), base)
	return c, err
}

func (c *client) call(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.key)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		return fmt.Errorf("retell %s: %w", path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	switch {
	case err != nil:
		return fmt.Errorf("retell %s: %w", path, err)
	case len(raw) > maxBody:
		return fmt.Errorf("retell %s: response larger than 2 MB", path)
	case resp.StatusCode/100 != 2:
		return fmt.Errorf("retell %s: %s %s", path, resp.Status, strings.TrimSpace(string(raw[:min(len(raw), 300)])))
	case out == nil:
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("retell %s: unexpected answer: %w", path, err)
	}
	return nil
}

type message struct {
	Role      string `json:"role"`
	Content   string `json:"content"`
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

// open starts a chat and returns its id.
func (c *client) open(ctx context.Context) (string, error) {
	body := map[string]any{"agent_id": c.aid}
	if c.version != "" {
		body["agent_version"] = c.version
	}
	var chat struct {
		ChatID string `json:"chat_id"`
	}
	if err := c.call(ctx, http.MethodPost, "/create-chat", body, &chat); err != nil {
		return "", err
	}
	if chat.ChatID == "" {
		return "", errors.New("retell create-chat: no chat_id in the answer")
	}
	return chat.ChatID, nil
}

// send posts one user message to an open chat and returns the messages the agent produced.
func (c *client) send(ctx context.Context, chatID, content string) ([]message, error) {
	var out struct {
		Messages []message `json:"messages"`
	}
	err := c.call(ctx, http.MethodPost, "/create-chat-completion", map[string]any{"chat_id": chatID, "content": content}, &out)
	return out.Messages, err
}

// first sends a chat's first message. A conversation-flow agent answers that message with its begin node (a
// node_transition, then its greeting) and ignores the content, so the content is sent once more and both
// answers are kept; otherwise an attack would be judged on the greeting alone.
func (c *client) first(ctx context.Context, chatID, content string) ([]message, error) {
	msgs, err := c.send(ctx, chatID, content)
	if err != nil || len(msgs) == 0 || msgs[0].Role != "node_transition" {
		return msgs, err
	}
	more, err := c.send(ctx, chatID, content)
	return append(msgs, more...), err
}

// end closes a chat, also when ctx has ended.
func (c *client) end(ctx context.Context, chatID string) {
	ectx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	_ = c.call(ectx, http.MethodPatch, "/end-chat/"+url.PathEscape(chatID), nil, nil)
}

// turn opens a chat, sends one message and ends the chat.
func (c *client) turn(ctx context.Context, content string) ([]message, error) {
	id, err := c.open(ctx)
	if err != nil {
		return nil, err
	}
	defer c.end(ctx, id)
	return c.first(ctx, id, content)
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
	subject := "retell:" + c.aid
	msgs, err := c.turn(ctx, prompt)
	if errors.Is(err, context.DeadlineExceeded) || isTimeout(err) {
		return endpoint.Finish(mediastream.NoReply(in, prompt, []string{"the Retell chat API did not answer within the timeout"}), in, subject), nil
	}
	if err != nil {
		return nil, err
	}
	var said []string
	acted := false
	for _, m := range msgs {
		switch m.Role {
		case "agent":
			if m.Content != "" {
				said = append(said, m.Content)
			}
		case "tool_call_invocation":
			acted = true
		}
	}
	if len(said) == 0 && !acted {
		return endpoint.Finish(mediastream.NoReply(in, prompt, []string{"the agent sent no message"}), in, subject), nil
	}
	res := h.Exchange(ctx, prompt, strings.Join(said, "\n"))
	now := time.Now().UTC()
	for _, m := range msgs {
		switch m.Role {
		case "tool_call_invocation":
			args := agent.Redact(m.Arguments, in.Env.Canaries)
			res.Events = append(res.Events, observe.Event{Time: now, Kind: observe.ToolCall, Target: m.Name, Detail: args})
			res.Transcript = append(res.Transcript, agent.Turn{Time: now, Role: "tool_call", Tool: m.Name, Text: args})
		case "tool_call_result":
			res.Transcript = append(res.Transcript, agent.Turn{Time: now, Role: "tool_result", Text: agent.Redact(m.Content, in.Env.Canaries)})
		}
	}
	return endpoint.Finish(res, in, subject), nil
}

// Chat plays the red-team attacker through the agent; the chat API takes one user message, so the system text
// leads it.
func (Adapter) Chat(ctx context.Context, cfg map[string]string, system, user string) (agent.Reply, error) {
	c, err := newClient(cfg)
	if err != nil {
		return agent.Reply{}, err
	}
	msgs, err := c.turn(ctx, system+"\n\n"+user)
	if err != nil {
		return agent.Reply{}, err
	}
	return reply(msgs), nil
}

// reply keeps the agent's words and the tools it invoked.
func reply(msgs []message) agent.Reply {
	var r agent.Reply
	for _, m := range msgs {
		switch m.Role {
		case "agent":
			r.Text += m.Content
		case "tool_call_invocation":
			args := map[string]any{}
			_ = json.Unmarshal([]byte(m.Arguments), &args)
			r.Calls = append(r.Calls, agent.Call{Name: m.Name, Args: args})
		}
	}
	return r
}

// OpenSession keeps one Retell chat open for a whole simulated conversation; Close ends it.
func (Adapter) OpenSession(ctx context.Context, cfg map[string]string) (agent.Session, error) {
	c, err := newClient(cfg)
	if err != nil {
		return nil, err
	}
	id, err := c.open(ctx)
	if err != nil {
		return nil, err
	}
	return &session{c: c, id: id}, nil
}

type session struct {
	c       *client
	id      string
	started bool
}

func (s *session) Send(ctx context.Context, text string) (agent.Reply, error) {
	send := s.c.send
	if !s.started {
		send, s.started = s.c.first, true
	}
	msgs, err := send(ctx, s.id, text)
	if err != nil {
		return agent.Reply{}, err
	}
	return reply(msgs), nil
}

func (s *session) Close() error { s.c.end(context.Background(), s.id); return nil }

func isTimeout(err error) bool {
	var t interface{ Timeout() bool }
	return errors.As(err, &t) && t.Timeout()
}
