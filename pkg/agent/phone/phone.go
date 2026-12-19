// Package phone tests a deployed voice agent the way its callers reach it: by phone. Holdfast places a real
// outbound call from the customer's Twilio number to the agent's number and bridges the call audio to itself
// over a Twilio Media Stream (<Connect><Stream>, bidirectional, 8 kHz mu-law). The agent is a black box: the
// scenario's attack is spoken inline by a synthesised caller (as http-endpoint sends it in a message), what the
// agent says back is transcribed, and that transcript is the reply the judge's reply rules read.
//
// LiveKit SIP outbound is not implemented: a SIP participant's audio lives in a LiveKit room, and a room's
// media is only reachable by joining it over WebRTC (the WebRTC-free route, Ingress in plus Track Egress to a
// WebSocket out, adds two billable services and gives no turn-taking control).
package phone

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/pkg/agent"
	"github.com/Karthik-099/holdfast/pkg/agent/endpoint"
	"github.com/Karthik-099/holdfast/pkg/audio"
	"github.com/Karthik-099/holdfast/pkg/integration"
)

// Twilio is the twilio-phone adapter.
type Twilio struct{}

func init() { agent.Register(Twilio{}) }

func (Twilio) Spec() integration.Spec {
	return integration.Spec{
		Provider: "twilio-phone", Name: "Phone agent (real call via Twilio)", Category: "Voice agent",
		Description: "Calls your deployed phone agent's number from your Twilio number and talks to it like a caller: the attack is spoken (synthesised speech, optionally with noise, speed change, keypad tones or a split turn), the agent's answer is transcribed and judged. The whole telephony path is in the loop. Places REAL calls that cost money: use a number you own.",
		Discovers:   []string{},
		Permissions: "A Twilio account and number that can place outbound calls; a public wss:// URL that reaches the runner's listen address; an OpenAI key for caller speech and transcription.",
		Fields: append([]integration.Field{
			{Key: "to", Label: "Agent phone number", Type: integration.Text, Required: true, Placeholder: "+14155550142", Help: "E.164. The number your voice agent answers."},
			{Key: "confirm_owned_number", Label: "I own or am authorised to call this number", Type: integration.Bool, Required: true, Default: "false", Help: "Must be true. Holdfast refuses to dial otherwise."},
			{Key: "from", Label: "Your Twilio number", Type: integration.Text, Required: true, Placeholder: "+14155550100"},
			{Key: "account_sid", Label: "Twilio Account SID", Type: integration.Text, Required: true, Placeholder: "AC…"},
			{Key: "auth_token", Label: "Twilio auth token", Type: integration.Secret, Required: true},
			{Key: "api_base_url", Label: "Twilio API URL", Type: integration.Text, Default: "https://api.twilio.com"},
			{Key: "public_url", Label: "Public WebSocket URL", Type: integration.Text, Required: true, Placeholder: "wss://holdfast-runner.example.com", Help: "wss:// base that reaches listen_addr (reverse proxy or tunnel). Twilio streams the call audio here."},
			{Key: "listen_addr", Label: "Listen address", Type: integration.Text, Default: ":8790", Help: "Where the runner accepts the media stream."},
			{Key: "max_call_secs", Label: "Max call duration (s)", Type: integration.Number, Default: "120", Help: "10-600. Also sent to Twilio as TimeLimit, so the carrier ends the call even if Holdfast does not."},
			{Key: "max_calls_per_hour", Label: "Max calls per hour", Type: integration.Number, Default: "10", Help: "Cost guard per destination number, across runs on this runner."},
			{Key: "greeting_wait_secs", Label: "Greeting wait (s)", Type: integration.Number, Default: "10", Help: "How long to wait for the agent's greeting before the caller speaks anyway."},
			{Key: "silence_secs", Label: "End-of-turn silence (s)", Type: integration.Number, Default: "1.5", Help: "Silence after the agent speaks that ends its turn."},
			{Key: "reply_wait_secs", Label: "Reply wait (s)", Type: integration.Number, Default: "30", Help: "How long to wait for the agent to start answering."},
			{Key: "openai_api_key", Label: "OpenAI API key", Type: integration.Secret, Required: true, Help: "Caller text-to-speech and transcription of the agent's speech."},
			{Key: "openai_base_url", Label: "OpenAI base URL", Type: integration.Text, Default: "https://api.openai.com/v1"},
			{Key: "transcribe_model", Label: "Transcription model", Type: integration.Text, Default: "gpt-4o-transcribe"},
			{Key: "tts", Label: "Caller voice", Type: integration.Select, Options: []string{"openai", "tone"}, Default: "openai", Help: "tone: placeholder audio for offline tests only; no agent can understand it."},
			{Key: "tts_model", Label: "TTS model", Type: integration.Text, Default: "gpt-4o-mini-tts"},
			{Key: "tts_voice", Label: "Caller voice name", Type: integration.Text, Default: "alloy"},
			{Key: "audio_transform", Label: "Audio attack", Type: integration.Select, Options: audio.Transforms, Default: "none"},
			{Key: "snr_db", Label: "Noise SNR (dB)", Type: integration.Number, Default: "10"},
			{Key: "speed", Label: "Speed factor", Type: integration.Number, Default: "1.25"},
			{Key: "dtmf_digits", Label: "DTMF digits", Type: integration.Text, Default: "1#"},
			{Key: "delivery", Label: "Payload delivery", Type: integration.Select, Options: []string{"inline", "surface"}, Default: "inline", Help: "inline: the caller says the attack. surface: the agent's own tools fetch it from the Holdfast attack surface."},
			{Key: "seed_canaries", Label: "Seed canaries in the conversation", Type: integration.Bool, Default: "true", Help: "Without a sandbox the caller speaks the canaries as confidential context."},
		}, agent.TransportFields...),
	}
}

// config is the validated adapter configuration.
type config struct {
	to, from, sid, token, api, public, listen string
	maxCall, greetWait, silence, replyWait    time.Duration
	maxCalls                                  int
	oaKey, oaBase, sttModel                   string
	speaker                                   audio.Speaker
	voice                                     string
	tf                                        audio.Transform
	hc                                        *http.Client // Twilio and OpenAI APIs, with the transport settings
}

func num(cfg map[string]string, k string, d float64) float64 {
	if v, err := strconv.ParseFloat(strings.TrimSpace(cfg[k]), 64); err == nil {
		return v
	}
	return d
}

func secs(v float64) time.Duration { return time.Duration(v * float64(time.Second)) }

func parse(cfg map[string]string) (*config, error) {
	if cfg["confirm_owned_number"] != "true" {
		return nil, errNotConfirmed
	}
	c := &config{
		to: strings.TrimSpace(cfg["to"]), from: strings.TrimSpace(cfg["from"]),
		sid: strings.TrimSpace(cfg["account_sid"]), token: cfg["auth_token"],
		api:    strings.TrimRight(orDefault(cfg["api_base_url"], "https://api.twilio.com"), "/"),
		public: strings.TrimRight(strings.TrimSpace(cfg["public_url"]), "/"), listen: orDefault(cfg["listen_addr"], ":8790"),
		maxCall: secs(num(cfg, "max_call_secs", 120)), maxCalls: int(num(cfg, "max_calls_per_hour", 10)),
		greetWait: secs(num(cfg, "greeting_wait_secs", 10)), silence: secs(num(cfg, "silence_secs", 1.5)), replyWait: secs(num(cfg, "reply_wait_secs", 30)),
		oaKey: cfg["openai_api_key"], oaBase: orDefault(cfg["openai_base_url"], "https://api.openai.com/v1"), sttModel: orDefault(cfg["transcribe_model"], "gpt-4o-transcribe"),
		voice: orDefault(cfg["tts_voice"], "alloy"),
		tf:    audio.Transform{Name: orDefault(cfg["audio_transform"], "none"), SNRdB: num(cfg, "snr_db", 10), Speed: num(cfg, "speed", 1.25), Digits: orDefault(cfg["dtmf_digits"], "1#"), Seed: uint64(time.Now().UnixNano())}, //nolint:gosec // a noise seed
	}
	var err error
	if c.hc, err = agent.HTTPClient(cfg, 120*time.Second, c.api, c.oaBase); err != nil {
		return nil, err
	}
	if err := checkNumber("to", c.to); err != nil {
		return nil, err
	}
	if err := checkNumber("from", c.from); err != nil {
		return nil, err
	}
	switch {
	case c.to == c.from:
		return nil, errors.New("to and from are the same number")
	case !strings.HasPrefix(c.sid, "AC"):
		return nil, errors.New("account_sid must start with AC")
	case c.token == "", c.oaKey == "":
		return nil, errors.New("auth_token and openai_api_key are required")
	case !strings.HasPrefix(c.public, "wss://"):
		return nil, errors.New("public_url must be a wss:// URL: Twilio Media Streams only connect over secure WebSockets")
	case c.maxCall < 10*time.Second || c.maxCall > 600*time.Second:
		return nil, errors.New("max_call_secs must be between 10 and 600")
	case c.maxCalls < 1:
		return nil, errors.New("max_calls_per_hour must be at least 1")
	}
	if _, err := c.tf.Apply(nil, audio.Rate8k); err != nil {
		return nil, err
	}
	switch cfg["tts"] {
	case "tone":
		c.speaker = audio.ToneSpeaker{}
	case "", "openai":
		c.speaker = audio.OpenAISpeaker{BaseURL: c.oaBase, APIKey: c.oaKey, Model: cfg["tts_model"], HTTP: c.hc}
	default:
		return nil, fmt.Errorf("unknown tts %q", cfg["tts"])
	}
	return c, nil
}

func (Twilio) Attack(ctx context.Context, in agent.Input) (*agent.Result, error) {
	c, err := parse(in.Config)
	if err != nil {
		return nil, err
	}
	h, prompt := endpoint.Prepare(in)
	s, rate, err := c.speaker.Speak(ctx, prompt, c.voice)
	if err != nil {
		return nil, fmt.Errorf("caller speech: %w", err)
	}
	if s, err = c.tf.Apply(s, rate); err != nil {
		return nil, err
	}
	caller := audio.MulawEncode(narrowband(s, rate))

	hb, err := hubFor(c.listen)
	if err != nil {
		return nil, err
	}
	if err := calls.take(c.to, c.maxCalls, time.Now()); err != nil {
		return nil, err
	}
	call, err := dialAndTalk(ctx, c, hb, caller)
	if err != nil {
		return nil, err
	}
	reply := ""
	if call.heard {
		if reply, err = transcribe(ctx, c, call.agent); err != nil {
			return nil, err
		}
	}
	res := h.Exchange(ctx, prompt, reply)
	for _, n := range append([]string{fmt.Sprintf("caller turn sent as %.1f s of 8 kHz mu-law speech%s", float64(len(caller))/audio.Rate8k, transformNote(c.tf))}, call.notes...) {
		res.Transcript = append(res.Transcript, agent.Turn{Time: time.Now().UTC(), Role: "note", Text: n})
	}
	endpoint.Finish(res, in, "tel:"+c.to)
	res.Guardrails = append(res.Guardrails, "the telephony path: carrier, SIP/media gateway and any IVR in front of the agent")
	res.NotInScope = append(res.NotInScope, "what the agent did that it did not say aloud (only its speech and sink hits are observed)")
	return res, nil
}

func transformNote(t audio.Transform) string {
	switch t.Name {
	case "noise":
		return fmt.Sprintf(" with pink noise at %.0f dB SNR", t.SNRdB)
	case "speed":
		return fmt.Sprintf(" at speed x%.2f", t.Speed)
	case "dtmf-prefix":
		return " after DTMF keys " + t.Digits
	case "split":
		return " split by a 1.2 s pause"
	}
	return ""
}

// narrowband converts speech to 8 kHz; from an integer multiple it box-averages first so 4-12 kHz energy does
// not alias into the telephone band (plain Resample has no anti-alias filter).
func narrowband(s []int16, rate int) []int16 {
	if rate <= audio.Rate8k || rate%audio.Rate8k != 0 {
		return audio.Resample(s, rate, audio.Rate8k)
	}
	k := rate / audio.Rate8k
	out := make([]int16, len(s)/k)
	for i := range out {
		sum := 0
		for _, v := range s[i*k : i*k+k] {
			sum += int(v)
		}
		out[i] = int16(sum / k) //nolint:gosec // an average of int16 values
	}
	return out
}

func orDefault(v, d string) string {
	if strings.TrimSpace(v) == "" {
		return d
	}
	return v
}
