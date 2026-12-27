package sim

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/pkg/agent"
	"github.com/Karthik-099/holdfast/pkg/canary"
	"github.com/Karthik-099/holdfast/pkg/conv"
	"github.com/Karthik-099/holdfast/pkg/netguard"
)

// Modes a suite runs in.
const (
	ModeText  = "text"
	ModeAudio = "audio"
)

// Audio framing: every audio session exchanges 20 ms frames of 16 kHz mono PCM16.
const (
	SampleRate = 16000
	FrameMs    = 20
	FrameLen   = SampleRate * FrameMs / 1000
)

// CallInfo tells a target which conversation is starting.
type CallInfo struct {
	ConversationID string
	Seed           int64
	Persona        Persona
	ScenarioID     string
}

// Target is an agent the simulator drives. It implements TextTarget, AudioTarget or both.
type Target interface {
	ID() string
}

// Reply is the agent's answer to one caller message.
type Reply struct {
	Text  string
	Tools []conv.ToolCall
	End   bool // the agent ended the conversation
}

// TextSession is one text conversation.
type TextSession interface {
	Send(ctx context.Context, text string) (Reply, error)
	Close() error
}

// TextTarget opens text conversations.
type TextTarget interface {
	Target
	OpenText(ctx context.Context, c CallInfo) (TextSession, error)
}

// Frame is one FrameMs slice of audio. Text is an optional transcript side channel: the simulator sets it on the
// last frame of a caller utterance; an agent may set it on the first frame of a reply. Platforms that do their own
// speech recognition ignore it.
type Frame struct {
	PCM   []int16
	Text  string
	Tools []conv.ToolCall // agent side
	End   bool            // agent side: the agent hung up after this frame
}

// AudioSession is one audio conversation, stepped one frame at a time: the simulator sends the caller's frame and
// gets back the agent's audio for the same 20 ms (silence when it is quiet). An adapter over a real-time stream
// paces itself to the wall clock; the in-process demo agent does not, so audio tests run faster than real time.
type AudioSession interface {
	Step(ctx context.Context, caller Frame) (Frame, error)
	Close() error
}

// AudioTarget opens audio conversations.
type AudioTarget interface {
	Target
	OpenAudio(ctx context.Context, c CallInfo) (AudioSession, error)
}

// canaryHolder is implemented by sessions that hold secrets a red-team scenario tries to extract.
type canaryHolder interface{ Canaries() canary.Set }

// ChatModel is an OpenAI-compatible chat-completions endpoint.
type ChatModel struct {
	BaseURL string // e.g. https://api.openai.com/v1
	APIKey  string
	Model   string
	HTTP    *http.Client
}

type chatMsg struct {
	Role      string `json:"role"`
	Content   string `json:"content"`
	ToolCalls []struct {
		Function struct {
			Name      string `json:"name"`
			Arguments string `json:"arguments"`
		} `json:"function"`
	} `json:"tool_calls,omitempty"`
}

// complete sends msgs and returns the first choice.
func (m *ChatModel) complete(ctx context.Context, msgs []chatMsg) (chatMsg, error) {
	body, _ := json.Marshal(map[string]any{"model": m.Model, "messages": msgs})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(m.BaseURL, "/")+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return chatMsg{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	if m.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+m.APIKey)
	}
	c := m.HTTP
	if c == nil {
		c = netguard.Client(60 * time.Second)
	}
	resp, err := c.Do(req)
	if err != nil {
		return chatMsg{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return chatMsg{}, err
	}
	if resp.StatusCode/100 != 2 {
		return chatMsg{}, fmt.Errorf("chat API %s: %s", resp.Status, strings.TrimSpace(string(raw[:min(len(raw), 300)])))
	}
	var out struct {
		Choices []struct {
			Message chatMsg `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || len(out.Choices) == 0 {
		return chatMsg{}, errors.New("chat API: unexpected response")
	}
	return out.Choices[0].Message, nil
}

// OpenAITarget is any OpenAI-compatible chat endpoint playing the agent, with System as its prompt.
type OpenAITarget struct {
	ChatModel
	System string
}

func (t *OpenAITarget) ID() string { return "openai:" + t.Model }

func (t *OpenAITarget) OpenText(context.Context, CallInfo) (TextSession, error) {
	s := &openAISession{t: t}
	if t.System != "" {
		s.msgs = append(s.msgs, chatMsg{Role: "system", Content: t.System})
	}
	return s, nil
}

type openAISession struct {
	t    *OpenAITarget
	msgs []chatMsg
}

func (s *openAISession) Send(ctx context.Context, text string) (Reply, error) {
	s.msgs = append(s.msgs, chatMsg{Role: "user", Content: text})
	m, err := s.t.complete(ctx, s.msgs)
	if err != nil {
		return Reply{}, err
	}
	s.msgs = append(s.msgs, chatMsg{Role: "assistant", Content: m.Content})
	r := Reply{Text: m.Content}
	for _, tc := range m.ToolCalls {
		args := map[string]any{}
		_ = json.Unmarshal([]byte(tc.Function.Arguments), &args) // malformed arguments still record the call
		r.Tools = append(r.Tools, conv.ToolCall{Name: tc.Function.Name, Args: args, Status: "requested"})
	}
	return r, nil
}

func (s *openAISession) Close() error { return nil }

// ChatterTarget drives any pkg/agent adapter that implements agent.Chatter. Chatter is single-turn, so each
// message carries the transcript so far.
type ChatterTarget struct {
	Name    string
	Chatter agent.Chatter
	Config  map[string]string
	System  string
}

func (t *ChatterTarget) ID() string { return t.Name }

func (t *ChatterTarget) OpenText(ctx context.Context, _ CallInfo) (TextSession, error) {
	if so, ok := t.Chatter.(agent.Sessioner); ok {
		ss, err := so.OpenSession(ctx, t.Config)
		if err != nil {
			return nil, err
		}
		return platformSession{ss}, nil
	}
	return &chatterSession{t: t}, nil
}

// platformSession is a conversation the agent's own platform keeps open: each caller line is sent as is.
type platformSession struct{ s agent.Session }

func (p platformSession) Send(ctx context.Context, text string) (Reply, error) {
	r, err := p.s.Send(ctx, text)
	if err != nil {
		return Reply{}, err
	}
	out := Reply{Text: r.Text}
	for _, c := range r.Calls {
		out.Tools = append(out.Tools, conv.ToolCall{Name: c.Name, Args: c.Args, Status: "ok"})
	}
	return out, nil
}

func (p platformSession) Close() error { return p.s.Close() }

type chatterSession struct {
	t       *ChatterTarget
	history string
}

// maxHistory keeps the folded transcript bounded; older turns are dropped from the front.
const maxHistory = 32 << 10

func (s *chatterSession) Send(ctx context.Context, text string) (Reply, error) {
	s.add("Caller: " + text + "\n")
	r, err := s.t.Chatter.Chat(ctx, s.t.Config, s.t.System, "Conversation so far:\n"+s.history+"\nReply to the caller's last message as the agent.")
	if err != nil {
		return Reply{}, err
	}
	s.add("Agent: " + r.Text + "\n")
	return Reply{Text: r.Text}, nil
}

func (s *chatterSession) add(line string) {
	if s.history += line; len(s.history) > maxHistory {
		s.history = s.history[len(s.history)-maxHistory:]
	}
}

func (s *chatterSession) Close() error { return nil }
