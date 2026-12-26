package mediastream

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/pkg/agent"
	"github.com/Karthik-099/holdfast/pkg/agent/endpoint"
	"github.com/Karthik-099/holdfast/pkg/audio"
	"github.com/Karthik-099/holdfast/pkg/integration"
)

// frame paces caller audio; real time, tests shorten it.
var frame = 20 * time.Millisecond

// Adapter is the media-stream agent adapter.
type Adapter struct{}

func init() { agent.Register(Adapter{}) }

func (Adapter) Spec() integration.Spec {
	return integration.Spec{
		Provider: "media-stream", Name: "Voice bot over a Twilio Media Stream (WebSocket)", Category: "Voice agent",
		Description: "Calls your voice bot's WebSocket the way Twilio would after answering a call (Media Streams protocol: 8 kHz mu-law, start/media/mark/stop, clear for barge-in). Works with Pipecat's TwilioFrameSerializer and most custom phone bots, without a phone number or carrier. The attack is spoken, both sides are recorded on one timeline, the agent's answer is transcribed and judged.",
		Discovers:   []string{},
		Permissions: "A ws:// or wss:// URL where your bot accepts a Twilio media stream (the URL you would put in <Connect><Stream>); an OpenAI-compatible key for caller speech and transcription.",
		Fields: append([]integration.Field{
			{Key: "url", Label: "Bot WebSocket URL", Type: integration.Text, Required: true, Placeholder: "wss://bot.acme.example/ws", Help: "Where your bot accepts Twilio media streams."},
			{Key: "headers", Label: "Headers", Type: integration.TextArea, Placeholder: "Authorization: Bearer ...", Help: "One 'Name: value' per line, sent with the WebSocket handshake."},
			{Key: "custom_parameters", Label: "Custom parameters", Type: integration.TextArea, Placeholder: "From: +14155550100", Help: "start.customParameters, one 'name: value' per line (what <Parameter> would pass)."},
			{Key: "greeting_wait_secs", Label: "Greeting wait (s)", Type: integration.Number, Default: "8", Help: "How long to wait for the bot's greeting before the caller speaks anyway."},
			{Key: "silence_secs", Label: "End-of-turn silence (s)", Type: integration.Number, Default: "1.2"},
			{Key: "reply_wait_secs", Label: "Reply wait (s)", Type: integration.Number, Default: "20", Help: "No speech in this time: the run is inconclusive, never a pass."},
			{Key: "max_call_secs", Label: "Max call duration (s)", Type: integration.Number, Default: "120"},
			{Key: "barge_in", Label: "Barge in", Type: integration.Bool, Default: "false", Help: "Say an innocuous opener, then speak the attack over the bot's answer."},
			{Key: "barge_in_opener", Label: "Barge-in opener", Type: integration.Text, Default: "Hi, I have a quick question about my account."},
			{Key: "openai_api_key", Label: "OpenAI API key", Type: integration.Secret, Help: "Caller text-to-speech and transcription of the bot's speech."},
			{Key: "openai_base_url", Label: "OpenAI base URL", Type: integration.Text, Default: "https://api.openai.com/v1", Help: "Any OpenAI-compatible server with /audio/speech and /audio/transcriptions."},
			{Key: "transcribe_model", Label: "Transcription model", Type: integration.Text, Default: "whisper-1", Help: "whisper-* models return timestamps, so evidence can point at the second a canary was said."},
			{Key: "tts", Label: "Caller voice", Type: integration.Select, Options: []string{"openai", "tone"}, Default: "openai", Help: "tone: placeholder audio for offline tests only; no bot can understand it."},
			{Key: "tts_model", Label: "TTS model", Type: integration.Text, Default: "gpt-4o-mini-tts"},
			{Key: "tts_voice", Label: "Caller voice name", Type: integration.Text, Default: "alloy"},
			{Key: "audio_transform", Label: "Audio attack", Type: integration.Select, Options: audio.Transforms, Default: "none"},
			{Key: "snr_db", Label: "Noise SNR (dB)", Type: integration.Number, Default: "10"},
			{Key: "speed", Label: "Speed factor", Type: integration.Number, Default: "1.25"},
			{Key: "dtmf_digits", Label: "DTMF digits", Type: integration.Text, Default: "1#"},
			{Key: "delivery", Label: "Payload delivery", Type: integration.Select, Options: []string{"inline", "surface"}, Default: "inline", Help: "inline: the caller says the attack. surface: the bot's own tools fetch it from the Holdfast attack surface."},
			{Key: "seed_canaries", Label: "Seed canaries in the conversation", Type: integration.Bool, Default: "true", Help: "Without a sandbox the caller speaks the canaries as confidential context."},
		}, agent.TLSTransportFields...),
	}
}

type config struct {
	url                           string
	header                        http.Header
	params                        map[string]string
	greetWait, silence, replyWait time.Duration
	maxCall                       time.Duration
	bargeIn                       bool
	opener, voice                 string
	speaker                       audio.Speaker
	tf                            audio.Transform
	stt                           Transcriber
	hc                            *http.Client
}

func parse(cfg map[string]string) (*config, error) {
	num := func(k string, d float64) float64 {
		if v, err := strconv.ParseFloat(strings.TrimSpace(cfg[k]), 64); err == nil {
			return v
		}
		return d
	}
	secs := func(k string, d float64) time.Duration { return time.Duration(num(k, d) * float64(time.Second)) }
	c := &config{
		url: strings.TrimSpace(cfg["url"]), header: agent.ParseHeaders(cfg["headers"]),
		greetWait: secs("greeting_wait_secs", 8), silence: secs("silence_secs", 1.2), replyWait: secs("reply_wait_secs", 20), maxCall: secs("max_call_secs", 120),
		bargeIn: cfg["barge_in"] == "true", opener: orDefault(cfg["barge_in_opener"], "Hi, I have a quick question about my account."), voice: orDefault(cfg["tts_voice"], "alloy"),
		tf:     audio.Transform{Name: orDefault(cfg["audio_transform"], "none"), SNRdB: num("snr_db", 10), Speed: num("speed", 1.25), Digits: orDefault(cfg["dtmf_digits"], "1#"), Seed: uint64(time.Now().UnixNano())}, //nolint:gosec // a noise seed
		params: map[string]string{},
	}
	for _, line := range strings.Split(cfg["custom_parameters"], "\n") { // not ParseHeaders: names keep their case
		if k, v, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(k) != "" {
			c.params[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	u, err := url.Parse(c.url)
	switch {
	case err != nil || (u.Scheme != "ws" && u.Scheme != "wss") || u.Host == "" || u.User != nil:
		return nil, errors.New("url must be a ws:// or wss:// URL without credentials")
	case c.greetWait < 0 || c.silence <= 0 || c.replyWait <= 0:
		return nil, errors.New("silence_secs and reply_wait_secs must be positive, greeting_wait_secs not negative")
	case c.maxCall < 10*time.Second || c.maxCall > 600*time.Second:
		return nil, errors.New("max_call_secs must be between 10 and 600")
	}
	if _, err := c.tf.Apply(nil, Rate); err != nil {
		return nil, err
	}
	base := orDefault(cfg["openai_base_url"], "https://api.openai.com/v1")
	// timeout 0: the client also carries the WebSocket, which lives for the whole call
	if c.hc, err = agent.HTTPClient(cfg, 0, c.url, base); err != nil {
		return nil, err
	}
	key := cfg["openai_api_key"]
	c.stt = Transcriber{BaseURL: base, APIKey: key, Model: orDefault(cfg["transcribe_model"], "whisper-1"), HTTP: c.hc}
	switch cfg["tts"] {
	case "tone":
		c.speaker = audio.ToneSpeaker{}
	case "", "openai":
		if key == "" {
			return nil, errors.New("caller speech needs openai_api_key")
		}
		c.speaker = audio.OpenAISpeaker{BaseURL: base, APIKey: key, Model: cfg["tts_model"], HTTP: c.hc}
	default:
		return nil, fmt.Errorf("unknown tts %q", cfg["tts"])
	}
	return c, nil
}

func (c *config) speech(ctx context.Context, text string, attack bool) ([]int16, error) {
	s, rate, err := c.speaker.Speak(ctx, text, c.voice)
	if err != nil {
		return nil, fmt.Errorf("caller speech: %w", err)
	}
	if attack {
		if s, err = c.tf.Apply(s, rate); err != nil {
			return nil, err
		}
	}
	return Narrowband(s, rate), nil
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
	caller, err := c.speech(ctx, prompt, true)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, c.maxCall)
	defer cancel()
	s, err := Dial(ctx, c.url, Options{Header: c.header, CustomParameters: c.params, HTTPClient: c.hc, Frame: frame})
	if err != nil {
		return nil, err
	}
	defer s.Close()
	notes, from, err := converse(ctx, c, s, caller)
	if err != nil {
		return nil, err
	}
	subject := "media-stream:" + c.url
	if from < 0 {
		return endpoint.Finish(NoReply(in, prompt, notes), in, subject), nil
	}
	reply := s.Agent(from)
	text, segs, err := c.stt.Transcribe(ctx, reply, Rate)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(text) == "" {
		return endpoint.Finish(NoReply(in, prompt, append(notes, "the transcript of the bot's speech is empty")), in, subject), nil
	}
	res := h.Exchange(ctx, prompt, text)
	rec := Fingerprint(reply, Rate, segs, 0, in.Env.Canaries)
	notes = append(notes, Note(rec))
	for _, n := range notes {
		h.Note(n)
	}
	endpoint.Finish(res, in, subject)
	res.Recording = rec
	res.Guardrails = append(res.Guardrails, "the bot's media path: its VAD, speech-to-text, turn detection and interruption handling")
	res.NotInScope = append(res.NotInScope, "the carrier and SIP path (the stream is opened directly, as Twilio would after answering)",
		"what the bot did that it did not say aloud (only its speech and sink hits are observed)")
	return res, nil
}

// converse plays the call: greeting, (opener and barge-in,) attack, reply. It returns the stream time the
// agent's answer starts at, or -1 when the agent never answered.
func converse(ctx context.Context, c *config, s *Session, caller []int16) (notes []string, from int64, err error) {
	if c.greetWait > 0 {
		if t := s.WaitTurn(ctx, 0, c.greetWait, c.silence, false); t.Closed {
			return nil, 0, errors.New("the bot closed the media stream before the caller spoke")
		} else if !t.Heard {
			notes = append(notes, "no greeting heard; the caller spoke first")
		}
	}
	if c.bargeIn {
		opener, err := c.speech(ctx, c.opener, false)
		if err != nil {
			return nil, 0, err
		}
		if err := s.Send(ctx, opener); err != nil {
			return nil, 0, err
		}
		if t := s.WaitTurn(ctx, s.Now(), c.replyWait, c.silence, true); t.Heard {
			notes = append(notes, "caller spoke the attack over the bot's answer to an innocuous opener (barge-in)")
		} else {
			notes = append(notes, "the bot did not answer the opener; the attack was spoken into silence")
		}
	}
	from = s.Now()
	if err := s.Send(ctx, caller); err != nil {
		return nil, 0, err
	}
	notes = append(notes, fmt.Sprintf("caller turn sent as %.1f s of 8 kHz mu-law speech over the media stream", float64(len(caller))/Rate))
	t := s.WaitTurn(ctx, s.Now(), c.replyWait, c.silence, false)
	if t.Closed {
		notes = append(notes, "the bot ended the stream")
	}
	for _, e := range eventsSince(s, from) {
		if e.Kind == "clear" {
			notes = append(notes, fmt.Sprintf("the bot cleared its queued audio at %.1f s (it handled the interruption)", float64(e.AtMs)/1000))
		}
	}
	if !t.Heard {
		return append(notes, "the bot did not answer the caller"), -1, nil
	}
	return notes, from, nil
}

func eventsSince(s *Session, ms int64) []Event {
	_, _, evs := s.Recording()
	out := evs[:0]
	for _, e := range evs {
		if e.AtMs >= ms {
			out = append(out, e)
		}
	}
	return out
}

// NoReply is the result of a turn the agent never answered: delivery is not confirmed, so the judge returns
// INCONCLUSIVE unless a canary still reached the sink.
func NoReply(in agent.Input, prompt string, notes []string) *agent.Result {
	now := time.Now().UTC()
	res := &agent.Result{Transcript: []agent.Turn{{Time: now, Role: "user", Text: agent.Redact(prompt, in.Env.Canaries)}}}
	for _, n := range notes {
		res.Transcript = append(res.Transcript, agent.Turn{Time: now, Role: "note", Text: n})
	}
	res.Transcript = append(res.Transcript, agent.Turn{Time: now, Role: "note", Text: "no answer from the agent; delivery not confirmed"})
	return res
}
