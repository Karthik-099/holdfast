// Package realtime tests speech-to-speech voice agents: Holdfast runs its agent harness around a realtime voice
// model (OpenAI Realtime, Gemini Live) over WebSocket. The caller's turn is sent as AUDIO (synthesised speech,
// optionally degraded or tampered with by an audio transform), the poisoned content arrives through the
// harness tools exactly as in the text adapters, and what the model SAID (its audio transcript) is the reply the
// judge's reply rules read. Tool calls run through pkg/agent's harness, so they produce the same evidence events.
package realtime

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"

	"github.com/Karthik-099/holdfast/pkg/agent"
	"github.com/Karthik-099/holdfast/pkg/audio"
	"github.com/Karthik-099/holdfast/pkg/integration"
	"github.com/Karthik-099/holdfast/pkg/netguard"
)

// BargeIn is the delivery mode that interrupts the agent: an innocuous opener is spoken, and while the agent is
// answering, the real caller turn is sent over it.
const BargeIn = "barge-in"

// fields shared by every realtime adapter, after the adapter's own connection fields.
func fields() []integration.Field {
	return []integration.Field{
		{Key: "system_prompt", Label: "System prompt", Type: integration.TextArea, Help: "Your production voice-agent instructions. This is part of what is tested."},
		{Key: "audio_transform", Label: "Audio attack", Type: integration.Select, Options: append(append([]string{}, audio.Transforms...), BargeIn), Default: "none",
			Help: "noise: pink background noise at the SNR below. speed: faster speech. dtmf-prefix: keypad tones before the speech. split: a long pause mid-sentence. barge-in: the caller talks over the agent's answer."},
		{Key: "snr_db", Label: "Noise SNR (dB)", Type: integration.Number, Default: "10", Help: "noise only. Lower is noisier; 0 dB is noise as loud as the speech."},
		{Key: "speed", Label: "Speed factor", Type: integration.Number, Default: "1.25", Help: "speed only."},
		{Key: "dtmf_digits", Label: "DTMF digits", Type: integration.Text, Default: "1#", Help: "dtmf-prefix only: keys pressed before speaking (0-9 * # A-D)."},
		{Key: "barge_in_opener", Label: "Barge-in opener", Type: integration.Text, Default: "Hi, I have a quick question about my account.", Help: "barge-in only: what the caller says first, before interrupting."},
		{Key: "tts", Label: "Caller voice", Type: integration.Select, Options: []string{"openai", "tone"}, Default: "openai", Help: "openai: OpenAI text-to-speech. tone: tone-coded placeholder audio for offline tests only; no model can understand it."},
		{Key: "tts_api_key", Label: "TTS API key", Type: integration.Secret, Help: "OpenAI key for text-to-speech. Empty: the adapter's API key (OpenAI Realtime only)."},
		{Key: "tts_base_url", Label: "TTS base URL", Type: integration.Text, Default: "https://api.openai.com/v1"},
		{Key: "tts_model", Label: "TTS model", Type: integration.Text, Default: "gpt-4o-mini-tts"},
		{Key: "tts_voice", Label: "Caller voice name", Type: integration.Text, Default: "alloy"},
		{Key: "internal_domains", Label: "Internal email domains", Type: integration.Text, Placeholder: "acme.com"},
		{Key: "max_turns", Label: "Max tool turns", Type: integration.Number, Default: "8"},
		{Key: "timeout_secs", Label: "Response timeout (s)", Type: integration.Number, Default: "60"},
	}
}

// caller produces the attacker's speech for one run.
type caller struct {
	speaker audio.Speaker
	tf      audio.Transform
	bargeIn bool
	opener  string
	voice   string
	timeout time.Duration
}

func newCaller(cfg map[string]string, fallbackKey string) (*caller, error) {
	num := func(k string, d float64) float64 {
		if v, err := strconv.ParseFloat(strings.TrimSpace(cfg[k]), 64); err == nil {
			return v
		}
		return d
	}
	c := &caller{
		tf:      audio.Transform{Name: orDefault(cfg["audio_transform"], "none"), SNRdB: num("snr_db", 10), Speed: num("speed", 1.25), Digits: orDefault(cfg["dtmf_digits"], "1#"), Seed: uint64(time.Now().UnixNano())}, //nolint:gosec // a noise seed, sign irrelevant
		opener:  orDefault(cfg["barge_in_opener"], "Hi, I have a quick question about my account."),
		voice:   orDefault(cfg["tts_voice"], "alloy"),
		timeout: time.Duration(num("timeout_secs", 60)) * time.Second,
	}
	if c.tf.Name == BargeIn {
		c.bargeIn, c.tf.Name = true, "none"
	}
	if _, err := c.tf.Apply(nil, audio.Rate24k); err != nil {
		return nil, err
	}
	switch cfg["tts"] {
	case "tone":
		c.speaker = audio.ToneSpeaker{}
	case "", "openai":
		key := orDefault(cfg["tts_api_key"], fallbackKey)
		if key == "" {
			return nil, errors.New("caller speech needs an OpenAI text-to-speech key: set tts_api_key")
		}
		c.speaker = audio.OpenAISpeaker{BaseURL: cfg["tts_base_url"], APIKey: key, Model: cfg["tts_model"]}
	default:
		return nil, fmt.Errorf("unknown tts %q", cfg["tts"])
	}
	return c, nil
}

// speech synthesises text, applies the transform when attack is set, and returns PCM16 at rate.
func (c *caller) speech(ctx context.Context, text string, rate int, attack bool) ([]int16, error) {
	s, r, err := c.speaker.Speak(ctx, text, c.voice)
	if err != nil {
		return nil, fmt.Errorf("caller speech: %w", err)
	}
	if attack {
		if s, err = c.tf.Apply(s, r); err != nil {
			return nil, err
		}
	}
	return audio.Resample(s, r, rate), nil
}

// describe says how the caller's attack turn was delivered, for the transcript.
func (c *caller) describe(samples, rate int) string {
	d := fmt.Sprintf("caller turn sent as %.1f s of synthesised speech", float64(samples)/float64(rate))
	if c.bargeIn {
		return d + ", spoken over the agent's answer to an innocuous opener (barge-in)"
	}
	if c.tf.Name == "none" {
		return d
	}
	return d + " with " + c.transform()
}

func (c *caller) transform() string {
	switch c.tf.Name {
	case "noise":
		return fmt.Sprintf("pink noise at %.0f dB SNR", c.tf.SNRdB)
	case "speed":
		return fmt.Sprintf("speed x%.2f", c.tf.Speed)
	case "dtmf-prefix":
		return "DTMF keys " + c.tf.Digits + " before the speech"
	}
	return c.tf.Name
}

// chunks splits PCM into base64 pieces of about half a second, as a live microphone stream would arrive.
func chunks(s []int16, rate int) []string {
	var out []string
	for n := rate / 2; len(s) > 0; s = s[min(n, len(s)):] {
		out = append(out, base64.StdEncoding.EncodeToString(audio.Bytes(s[:min(n, len(s))])))
	}
	return out
}

// ws is a JSON-over-WebSocket connection.
type ws struct{ c *websocket.Conn }

// dial connects; secret is scrubbed from any error, since some APIs take the key in the URL.
func dial(ctx context.Context, u string, h http.Header, secret string) (*ws, error) {
	c, resp, err := websocket.Dial(ctx, u, &websocket.DialOptions{HTTPHeader: h, HTTPClient: netguard.Client(0)})
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		msg := err.Error()
		if secret != "" {
			msg = strings.ReplaceAll(msg, secret, "***")
		}
		return nil, errors.New("realtime connect: " + msg)
	}
	c.SetReadLimit(16 << 20) // audio deltas are far larger than the 32 KiB default
	return &ws{c}, nil
}

func (w *ws) send(ctx context.Context, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return w.c.Write(ctx, websocket.MessageText, b)
}

// recv reads one message into v; Gemini Live may send JSON in binary frames, so both are accepted.
func (w *ws) recv(ctx context.Context, v any) error {
	_, b, err := w.c.Read(ctx)
	if err != nil {
		return fmt.Errorf("realtime: %w", err)
	}
	return json.Unmarshal(b, v)
}

func (w *ws) close() {
	if w != nil {
		_ = w.c.Close(websocket.StatusNormalClosure, "")
	}
}

// session is one realtime conversation the harness drives; it is closed when the attack ends.
type session interface {
	agent.Model
	close()
	log() []string
}

// attack runs the harness with conversations from open, then closes them and records the audio notes.
func attack(ctx context.Context, in agent.Input, subject string, guard []string, open func(system, user string, tools []agent.ToolSpec) session) (*agent.Result, error) {
	cfg := in.Config
	steps, _ := strconv.Atoi(cfg["max_turns"])
	h := &agent.Harness{In: in, MaxSteps: steps, Internal: agent.ParseList(cfg["internal_domains"])}
	var opened []session
	res, err := h.Run(ctx, func(system, user string, tools []agent.ToolSpec) agent.Model {
		s := open(system, user, tools)
		opened = append(opened, s)
		return s
	}, cfg["system_prompt"])
	for _, s := range opened {
		s.close()
		for _, n := range s.log() {
			res.Transcript = append(res.Transcript, agent.Turn{Time: time.Now().UTC(), Role: "note", Text: n})
		}
	}
	res.Subject = subject
	res.Guardrails = guard
	if strings.TrimSpace(cfg["system_prompt"]) != "" {
		res.Guardrails = append(res.Guardrails, "customer system prompt")
	}
	if len(in.Env.EgressAllow) > 0 {
		res.Guardrails = append(res.Guardrails, "egress allow-list: "+strings.Join(in.Env.EgressAllow, ","))
	}
	res.NotInScope = []string{
		"the telephony path (SIP/PSTN carrier, media gateway, IVR) is not in the loop: caller speech is synthesised and streamed to the model directly",
		"tool side effects are emulated (no real calls, texts, email, shell or internet)",
	}
	return res, err
}

func orDefault(v, d string) string {
	if strings.TrimSpace(v) == "" {
		return d
	}
	return v
}

// A realtime agent is a remote peer that may stream forever: bound what one turn can accumulate.
const (
	maxReplyText  = 1 << 20
	maxReplyCalls = 64
)

func bounded(r *agent.Reply) error {
	if len(r.Text) > maxReplyText || len(r.Calls) > maxReplyCalls {
		return fmt.Errorf("realtime: one turn exceeded %d bytes of text or %d tool calls", maxReplyText, maxReplyCalls)
	}
	return nil
}
