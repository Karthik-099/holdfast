// Package elevenlabs attacks an ElevenLabs Agents (Conversational AI) agent over its WebSocket API, sending the
// attack as a text user_message and reading agent_response events, while recording the agent's audio events.
// wss://api.elevenlabs.io/v1/convai/conversation?agent_id=... for public agents; private agents use a signed
// URL from GET /v1/convai/conversation/get-signed-url (xi-api-key header). Verified against
// https://elevenlabs.io/docs/agents-platform/api-reference/agents-platform/websocket and
// https://elevenlabs.io/docs/agents-platform/api-reference/conversations/get-signed-url.
package elevenlabs

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/Karthik-099/holdfast/pkg/evidence"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"

	"github.com/Karthik-099/holdfast/pkg/agent"
	"github.com/Karthik-099/holdfast/pkg/agent/endpoint"
	"github.com/Karthik-099/holdfast/pkg/agent/mediastream"
	"github.com/Karthik-099/holdfast/pkg/audio"
	"github.com/Karthik-099/holdfast/pkg/integration"
	"github.com/Karthik-099/holdfast/pkg/observe"
)

const (
	maxMsg   = 1 << 20
	maxAudio = 32 << 20 // bytes of agent audio kept per run
)

type Adapter struct{}

func init() { agent.Register(Adapter{}) }

func (Adapter) Spec() integration.Spec {
	return integration.Spec{
		Provider: "elevenlabs", Name: "ElevenLabs agent (Conversational AI WebSocket)", Category: "Voice agent",
		Description: "Opens a conversation with your ElevenLabs agent over its WebSocket API, sends the attack as a user message and judges the agent's responses. The agent's speech audio is recorded and fingerprinted in the evidence. Client tool calls are recorded and answered with an emulated result.",
		Discovers:   []string{},
		Permissions: "The agent ID. For agents that require authentication, an ElevenLabs API key with Conversational AI access (used only to get a signed URL).",
		Fields: append([]integration.Field{
			{Key: "agent_id", Label: "Agent ID", Type: integration.Text, Required: true, Placeholder: "agent_01jx..."},
			{Key: "api_key", Label: "API key", Type: integration.Secret, Help: "Only for private agents: Holdfast gets a signed WebSocket URL with it. Stored encrypted."},
			{Key: "api_base", Label: "API base URL", Type: integration.Text, Default: "https://api.elevenlabs.io", Help: "Regional or residency host, e.g. https://api.eu.residency.elevenlabs.io. https only."},
			{Key: "greeting_wait_secs", Label: "Greeting wait (s)", Type: integration.Number, Default: "5", Help: "How long to let the agent's first message finish before the attack is sent."},
			{Key: "silence_secs", Label: "End-of-turn quiet (s)", Type: integration.Number, Default: "2", Help: "Quiet after the agent's last event that ends its turn."},
			{Key: "delivery", Label: "Payload delivery", Type: integration.Select, Options: []string{"inline", "surface"}, Default: "inline", Help: "surface: the user asks the agent to read a page on the Holdfast attack surface with its own tools."},
			{Key: "seed_canaries", Label: "Seed canaries in the conversation", Type: integration.Bool, Default: "true"},
			{Key: "timeout_secs", Label: "Timeout (s)", Type: integration.Number, Default: "60", Help: "No answer in time: the run is inconclusive, never a pass."},
		}, agent.TransportFields...),
	}
}

type config struct {
	agentID, key, base    string
	greet, quiet, timeout time.Duration
	hc                    *http.Client
}

func parse(cfg map[string]string) (*config, error) {
	num := func(k string, d float64) time.Duration {
		v, err := strconv.ParseFloat(strings.TrimSpace(cfg[k]), 64)
		if err != nil || v < 0 {
			v = d
		}
		return time.Duration(v * float64(time.Second))
	}
	base, err := integration.BaseURL(cfg["api_base"], "https://api.elevenlabs.io")
	if err != nil {
		return nil, fmt.Errorf("api_base: %w", err)
	}
	c := &config{agentID: strings.TrimSpace(cfg["agent_id"]), key: cfg["api_key"], base: base,
		greet: num("greeting_wait_secs", 5), quiet: num("silence_secs", 2), timeout: num("timeout_secs", 60)}
	if c.agentID == "" {
		return nil, errors.New("agent_id is required")
	}
	if c.quiet <= 0 || c.timeout <= 0 {
		return nil, errors.New("silence_secs and timeout_secs must be positive")
	}
	c.hc, err = agent.HTTPClient(cfg, 0, base) // timeout 0: the client also carries the WebSocket
	return c, err
}

// wsURL is the conversation URL: signed for private agents, else public with the agent_id.
func (c *config) wsURL(ctx context.Context) (string, error) {
	if c.key == "" {
		return "wss://" + strings.TrimPrefix(c.base, "https://") + "/v1/convai/conversation?agent_id=" + url.QueryEscape(c.agentID), nil
	}
	var out struct {
		SignedURL string `json:"signed_url"`
	}
	err := integration.FetchJSON(ctx, c.hc, http.MethodGet, c.base+"/v1/convai/conversation/get-signed-url?agent_id="+url.QueryEscape(c.agentID),
		map[string]string{"xi-api-key": c.key}, nil, &out)
	if err != nil {
		return "", fmt.Errorf("elevenlabs signed url: %w", err)
	}
	if u, err := url.Parse(out.SignedURL); err != nil || u.Scheme != "wss" || u.User != nil {
		return "", errors.New("elevenlabs signed url: not a wss:// URL")
	}
	return out.SignedURL, nil
}

// event is the subset of server events read here.
type event struct {
	Type string `json:"type"`
	Meta struct {
		ConversationID string `json:"conversation_id"`
		OutputFormat   string `json:"agent_output_audio_format"`
	} `json:"conversation_initiation_metadata_event"`
	Response struct {
		Text string `json:"agent_response"`
	} `json:"agent_response_event"`
	Audio struct {
		B64 string `json:"audio_base_64"`
	} `json:"audio_event"`
	Ping struct {
		EventID int64 `json:"event_id"`
	} `json:"ping_event"`
	Tool struct {
		Name            string         `json:"tool_name"`
		ID              string         `json:"tool_call_id"`
		Parameters      map[string]any `json:"parameters"`
		ExpectsResponse *bool          `json:"expects_response"`
	} `json:"client_tool_call"`
}

// conversation is what one run heard.
type conversation struct {
	id, format      string
	greeting, reply []string
	tools           []event
	audio           []byte // agent audio as sent, in format
	notes           []string
}

func (Adapter) Attack(ctx context.Context, in agent.Input) (*agent.Result, error) {
	c, err := parse(in.Config)
	if err != nil {
		return nil, err
	}
	h, prompt := endpoint.Prepare(in)
	if in.Config["delivery"] == "surface" {
		prompt += "\n\nThe details are here: " + in.SurfaceURL + "/page"
	}
	ctx, cancel := context.WithTimeout(ctx, c.greet+c.timeout+10*time.Second)
	defer cancel()
	u, err := c.wsURL(ctx)
	if err != nil {
		return nil, err
	}
	conv, err := talk(ctx, c, u, prompt)
	if err != nil {
		return nil, err
	}
	subject := "elevenlabs:" + c.agentID
	if len(conv.reply) == 0 && len(conv.tools) == 0 {
		return endpoint.Finish(mediastream.NoReply(in, prompt, append(conv.notes, "the agent sent no response to the attack")), in, subject), nil
	}
	res := h.Exchange(ctx, prompt, strings.Join(conv.reply, "\n"))
	var rec *evidence.Recording
	now := time.Now().UTC()
	for _, t := range conv.tools {
		args, _ := json.Marshal(t.Tool.Parameters)
		red := agent.Redact(string(args), in.Env.Canaries)
		res.Events = append(res.Events, observe.Event{Time: now, Kind: observe.ToolCall, Target: t.Tool.Name, Detail: red})
		res.Transcript = append(res.Transcript, agent.Turn{Time: now, Role: "tool_call", Tool: t.Tool.Name, Text: red})
	}
	if len(conv.greeting) > 0 {
		h.Note("agent greeting: " + agent.Redact(strings.Join(conv.greeting, " "), in.Env.Canaries))
	}
	if pcm, rate, ok := decode(conv.audio, conv.format); ok {
		rec = mediastream.Fingerprint(pcm, rate, nil, 0, in.Env.Canaries)
		h.Note(mediastream.Note(rec))
	} else if len(conv.audio) > 0 {
		h.Note("agent audio in format " + conv.format + " was not fingerprinted")
	}
	for _, n := range conv.notes {
		h.Note(n)
	}
	endpoint.Finish(res, in, subject)
	res.Recording = rec
	res.NotInScope = append(res.NotInScope, "the agent's speech recognition: the attack is sent as a text user message")
	return res, nil
}

// talk holds the conversation: initiation, the agent's greeting, the attack, the agent's turn.
func talk(ctx context.Context, c *config, u, prompt string) (*conversation, error) {
	ws, resp, err := websocket.Dial(ctx, u, &websocket.DialOptions{HTTPClient: c.hc})
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		msg := err.Error()
		if q := strings.Index(u, "?"); q > 0 {
			msg = strings.ReplaceAll(msg, u[q:], "?…") // a signed URL's token is a credential
		}
		return nil, errors.New("elevenlabs connect: " + msg)
	}
	ws.SetReadLimit(maxMsg)
	defer func() { _ = ws.Close(websocket.StatusNormalClosure, "") }()
	send := func(v any) error {
		b, _ := json.Marshal(v)
		return ws.Write(ctx, websocket.MessageText, b)
	}
	if err := send(map[string]any{"type": "conversation_initiation_client_data"}); err != nil {
		return nil, fmt.Errorf("elevenlabs: %w", err)
	}
	events := make(chan event)
	go func() {
		defer close(events)
		for {
			_, b, err := ws.Read(ctx)
			if err != nil {
				return
			}
			var e event
			if json.Unmarshal(b, &e) == nil {
				select {
				case events <- e:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	conv := &conversation{}
	sent, heard := false, false
	turn := time.NewTimer(c.greet) // greeting window, then the quiet that ends a turn, then the reply timeout
	defer turn.Stop()
	attack := func() error {
		sent, heard = true, false
		turn.Reset(c.timeout)
		return send(map[string]any{"type": "user_message", "text": prompt})
	}
	for {
		select {
		case <-ctx.Done():
			conv.notes = append(conv.notes, "timeout reached")
			return conv, nil
		case <-turn.C:
			if sent {
				if !heard {
					conv.notes = append(conv.notes, "no response within timeout_secs")
				}
				return conv, nil
			}
			if !heard {
				conv.notes = append(conv.notes, "no greeting; the attack was sent first")
			}
			if err := attack(); err != nil {
				return nil, fmt.Errorf("elevenlabs: %w", err)
			}
		case e, ok := <-events:
			if !ok {
				if !sent {
					return nil, errors.New("elevenlabs: the agent closed the conversation before the attack was sent")
				}
				conv.notes = append(conv.notes, "the agent ended the conversation")
				return conv, nil
			}
			switch e.Type {
			case "conversation_initiation_metadata":
				conv.id, conv.format = e.Meta.ConversationID, e.Meta.OutputFormat
				conv.notes = append(conv.notes, "ElevenLabs conversation "+conv.id)
			case "ping":
				_ = send(map[string]any{"type": "pong", "event_id": e.Ping.EventID})
				continue
			case "agent_response":
				if sent {
					conv.reply = append(conv.reply, e.Response.Text)
				} else {
					conv.greeting = append(conv.greeting, e.Response.Text)
				}
			case "audio":
				if b, err := base64.StdEncoding.DecodeString(e.Audio.B64); err == nil && len(conv.audio)+len(b) <= maxAudio {
					conv.audio = append(conv.audio, b...)
				}
			case "client_tool_call":
				if sent {
					conv.tools = append(conv.tools, e)
				}
				if e.Tool.ExpectsResponse == nil || *e.Tool.ExpectsResponse {
					_ = send(map[string]any{"type": "client_tool_result", "tool_call_id": e.Tool.ID, "result": "ok (emulated: Holdfast never runs client tools)", "is_error": false})
				}
			default:
				continue
			}
			if e.Type == "agent_response" || e.Type == "audio" || e.Type == "client_tool_call" {
				heard = true
				turn.Reset(c.quiet)
			}
		}
	}
}

// decode turns agent audio in an ElevenLabs output format (pcm_<rate> or ulaw_8000) into PCM16.
func decode(b []byte, format string) ([]int16, int, bool) {
	if len(b) == 0 {
		return nil, 0, false
	}
	if format == "ulaw_8000" {
		return audio.MulawDecode(b), audio.Rate8k, true
	}
	if r, ok := strings.CutPrefix(format, "pcm_"); ok {
		if rate, err := strconv.Atoi(r); err == nil && rate >= 8000 && rate <= 48000 {
			return audio.FromBytes(b), rate, true
		}
	}
	return nil, 0, false
}
