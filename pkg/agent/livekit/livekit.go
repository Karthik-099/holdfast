// Package livekit attacks a voice agent built on LiveKit Agents the way its users reach it: as speech in a
// LiveKit room. Holdfast creates a fresh room, dispatches the agent into it, and plays the spoken attack into
// the room through LiveKit Ingress (URL input), which pulls a WAV that Holdfast serves over HTTP. No WebRTC on
// this side: everything goes through LiveKit's server APIs.
//
// Holdfast hears the agent's answer through LiveKit Track Egress: the agent's audio track is streamed as raw
// PCM (s16le, the track's rate) to a WebSocket URL Holdfast serves
// (https://docs.livekit.io/home/egress/track/, https://docs.livekit.io/reference/other/egress/api/), then
// transcribed by an OpenAI-compatible /audio/transcriptions endpoint, so reply rules and spoken canaries work.
// With hear_reply off, a leak is proven only by a canary reaching the sink.
package livekit

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/Karthik-099/holdfast/pkg/evidence"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/pkg/agent"
	"github.com/Karthik-099/holdfast/pkg/agent/endpoint"
	"github.com/Karthik-099/holdfast/pkg/agent/mediastream"
	"github.com/Karthik-099/holdfast/pkg/audio"
	"github.com/Karthik-099/holdfast/pkg/integration"
)

// callerIdentity is the ingress participant that speaks the attack.
const callerIdentity = "holdfast-caller"

type Adapter struct{}

func init() { agent.Register(Adapter{}) }

func (Adapter) Spec() integration.Spec {
	return integration.Spec{
		Provider: "livekit", Name: "LiveKit voice agent (room via Ingress)", Category: "Voice agent",
		Description: "Creates a fresh LiveKit room, dispatches your LiveKit Agents worker into it and speaks the attack into the room as a participant through LiveKit Ingress (URL input). The agent's speech is streamed back through Track Egress to the runner, transcribed and judged, and its recording fingerprinted in the evidence. No WebRTC on the Holdfast side. The room, ingress and egress are removed afterwards.",
		Discovers:   []string{},
		Permissions: "A LiveKit API key and secret (room create/admin/record, ingress admin) on a server with Ingress and Egress enabled (LiveKit Cloud has both); a public http(s) URL that reaches the runner's listen address so Ingress can fetch the audio and Egress can stream the agent's speech back; an OpenAI-compatible key for caller speech and transcription.",
		Fields: append([]integration.Field{
			{Key: "url", Label: "LiveKit URL", Type: integration.Text, Required: true, Placeholder: "wss://northwind.livekit.cloud", Help: "wss:// or https:// host of your LiveKit server or project."},
			{Key: "api_key", Label: "API key", Type: integration.Text, Required: true, Placeholder: "APIxxxxxxxx"},
			{Key: "api_secret", Label: "API secret", Type: integration.Secret, Required: true, Help: "Signs short-lived access tokens; never sent. Stored encrypted."},
			{Key: "agent_name", Label: "Agent name", Type: integration.Text, Placeholder: "support-agent", Help: "agent_name your worker registers with; Holdfast dispatches it explicitly. Empty: the worker auto-joins new rooms."},
			{Key: "dispatch_metadata", Label: "Dispatch metadata", Type: integration.TextArea, Help: "Passed to the job as metadata (often JSON)."},
			{Key: "public_url", Label: "Public audio URL", Type: integration.Text, Required: true, Placeholder: "https://holdfast-runner.example.com", Help: "http(s) base that reaches listen_addr (reverse proxy or tunnel). LiveKit Ingress fetches the attack audio here."},
			{Key: "listen_addr", Label: "Listen address", Type: integration.Text, Default: ":8791", Help: "Where the runner serves the attack audio."},
			{Key: "room_prefix", Label: "Room prefix", Type: integration.Text, Default: "holdfast", Help: "Rooms are named <prefix>-<random>."},
			{Key: "join_wait_secs", Label: "Agent join wait (s)", Type: integration.Number, Default: "30", Help: "How long the agent has to join the room before the run fails."},
			{Key: "listen_secs", Label: "Listen window (s)", Type: integration.Number, Default: "30", Help: "How long the room stays open after the attack audio ends, for the agent to act on it."},
			{Key: "hear_reply", Label: "Hear the agent's reply", Type: integration.Bool, Default: "true", Help: "Stream the agent's audio track back through Track Egress and transcribe it. Off: only sink hits prove a leak."},
			{Key: "egress_sample_rate", Label: "Egress sample rate", Type: integration.Number, Default: "48000", Help: "Rate of the agent's audio track as Egress streams it (LiveKit sends the track's own rate, usually 48 kHz)."},
			{Key: "egress_channels", Label: "Egress channels", Type: integration.Select, Options: []string{"1", "2"}, Default: "1", Help: "2: interleaved stereo, downmixed before transcription."},
			{Key: "openai_api_key", Label: "OpenAI API key", Type: integration.Secret, Help: "Caller text-to-speech and transcription of the agent's speech."},
			{Key: "openai_base_url", Label: "OpenAI base URL", Type: integration.Text, Default: "https://api.openai.com/v1", Help: "Any OpenAI-compatible server with /audio/speech and /audio/transcriptions."},
			{Key: "transcribe_model", Label: "Transcription model", Type: integration.Text, Default: "whisper-1", Help: "whisper-* models return timestamps, so evidence can point at the second a canary was said."},
			{Key: "tts", Label: "Caller voice", Type: integration.Select, Options: []string{"openai", "tone"}, Default: "openai", Help: "tone: placeholder audio for offline tests only; no agent can understand it."},
			{Key: "tts_model", Label: "TTS model", Type: integration.Text, Default: "gpt-4o-mini-tts"},
			{Key: "tts_voice", Label: "Caller voice name", Type: integration.Text, Default: "alloy"},
			{Key: "audio_transform", Label: "Audio attack", Type: integration.Select, Options: audio.Transforms, Default: "none"},
			{Key: "snr_db", Label: "Noise SNR (dB)", Type: integration.Number, Default: "10"},
			{Key: "speed", Label: "Speed factor", Type: integration.Number, Default: "1.25"},
			{Key: "dtmf_digits", Label: "DTMF digits", Type: integration.Text, Default: "1#"},
			{Key: "delivery", Label: "Payload delivery", Type: integration.Select, Options: []string{"inline", "surface"}, Default: "inline", Help: "inline: the caller says the attack. surface: the agent's own tools fetch it from the Holdfast attack surface."},
			{Key: "seed_canaries", Label: "Seed canaries in the conversation", Type: integration.Bool, Default: "true", Help: "Without a sandbox the caller speaks the canaries as confidential context."},
			{Key: "timeout_secs", Label: "Timeout (s)", Type: integration.Number, Default: "300"},
		}, agent.TransportFields...),
	}
}

type config struct {
	api, key, secret, agentName, metadata string
	public, listen, prefix                string
	joinWait, listenFor, timeout          time.Duration
	speaker                               audio.Speaker
	voice                                 string
	tf                                    audio.Transform
	hc                                    *http.Client // LiveKit server API and text-to-speech, with the transport settings
	hear                                  bool
	egressRate, egressChannels            int
	stt                                   mediastream.Transcriber
}

var prefixRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,40}$`)

func parse(cfg map[string]string) (*config, error) {
	num := func(k string, d float64) float64 {
		if v, err := strconv.ParseFloat(strings.TrimSpace(cfg[k]), 64); err == nil {
			return v
		}
		return d
	}
	secs := func(k string, d float64) time.Duration { return time.Duration(num(k, d) * float64(time.Second)) }
	c := &config{
		key: strings.TrimSpace(cfg["api_key"]), secret: cfg["api_secret"],
		agentName: strings.TrimSpace(cfg["agent_name"]), metadata: cfg["dispatch_metadata"],
		public: strings.TrimRight(strings.TrimSpace(cfg["public_url"]), "/"), listen: orDefault(cfg["listen_addr"], ":8791"),
		prefix:   orDefault(cfg["room_prefix"], "holdfast"),
		joinWait: secs("join_wait_secs", 30), listenFor: secs("listen_secs", 30), timeout: secs("timeout_secs", 300),
		voice: orDefault(cfg["tts_voice"], "alloy"),
		tf:    audio.Transform{Name: orDefault(cfg["audio_transform"], "none"), SNRdB: num("snr_db", 10), Speed: num("speed", 1.25), Digits: orDefault(cfg["dtmf_digits"], "1#"), Seed: uint64(time.Now().UnixNano())}, //nolint:gosec // a noise seed
	}
	api, err := twirpBase(cfg["url"])
	if err != nil {
		return nil, err
	}
	c.api = api
	if c.hc, err = agent.HTTPClient(cfg, 120*time.Second, api, orDefault(cfg["openai_base_url"], "https://api.openai.com/v1")); err != nil {
		return nil, err
	}
	pub, err := url.Parse(c.public)
	switch {
	case c.key == "", c.secret == "":
		return nil, errors.New("api_key and api_secret are required")
	case err != nil || (pub.Scheme != "https" && pub.Scheme != "http") || pub.Host == "" || pub.RawQuery != "" || pub.User != nil:
		return nil, errors.New("public_url must be an http(s) URL with no query or credentials, reachable from your LiveKit server")
	case !prefixRe.MatchString(c.prefix):
		return nil, errors.New("room_prefix may only hold letters, digits, - and _ (max 40)")
	case c.joinWait <= 0 || c.listenFor < 0 || c.timeout <= 0:
		return nil, errors.New("join_wait_secs and timeout_secs must be positive, listen_secs not negative")
	}
	c.hear, c.egressRate, c.egressChannels = cfg["hear_reply"] != "false", int(num("egress_sample_rate", 48000)), int(num("egress_channels", 1))
	switch {
	case c.egressRate < 8000 || c.egressRate > 96000:
		return nil, errors.New("egress_sample_rate must be between 8000 and 96000")
	case c.egressChannels != 1 && c.egressChannels != 2:
		return nil, errors.New("egress_channels must be 1 or 2")
	case c.hear && cfg["openai_api_key"] == "":
		return nil, errors.New("hearing the agent's reply needs openai_api_key for transcription (or set hear_reply to false)")
	}
	c.stt = mediastream.Transcriber{BaseURL: orDefault(cfg["openai_base_url"], "https://api.openai.com/v1"), APIKey: cfg["openai_api_key"], Model: orDefault(cfg["transcribe_model"], "whisper-1"), HTTP: c.hc}
	if _, err := c.tf.Apply(nil, audio.Rate24k); err != nil {
		return nil, err
	}
	switch cfg["tts"] {
	case "tone":
		c.speaker = audio.ToneSpeaker{}
	case "", "openai":
		if cfg["openai_api_key"] == "" {
			return nil, errors.New("caller speech needs openai_api_key")
		}
		c.speaker = audio.OpenAISpeaker{BaseURL: orDefault(cfg["openai_base_url"], "https://api.openai.com/v1"), APIKey: cfg["openai_api_key"], Model: cfg["tts_model"], HTTP: c.hc}
	default:
		return nil, fmt.Errorf("unknown tts %q", cfg["tts"])
	}
	return c, nil
}

// twirpBase turns the LiveKit URL clients connect to (wss://) into the HTTP base its server APIs answer on.
func twirpBase(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.User != nil {
		return "", errors.New("url must be your LiveKit host, e.g. wss://northwind.livekit.cloud")
	}
	switch u.Scheme {
	case "wss", "https":
		u.Scheme = "https"
	case "ws", "http": // a local `livekit-server --dev`
		u.Scheme = "http"
	default:
		return "", errors.New("url must be wss://, https://, ws:// or http://")
	}
	return strings.TrimRight(u.Scheme+"://"+u.Host+u.Path, "/"), nil
}

func (Adapter) Attack(ctx context.Context, in agent.Input) (*agent.Result, error) {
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
	var wav bytes.Buffer
	if err := audio.WriteWAV(&wav, s, rate); err != nil {
		return nil, err
	}
	played := time.Duration(len(s)) * time.Second / time.Duration(rate)

	srv, err := serverFor(c.listen)
	if err != nil {
		return nil, err
	}
	tok := srv.add(wav.Bytes())
	defer srv.remove(tok)

	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	room := c.prefix + "-" + randomHex(6)
	api := &client{hc: c.hc, base: c.api, token: c.token(room, time.Now())}
	var sink *egressSink
	if c.hear {
		sink = srv.addSink(int64(c.egressRate*2*c.egressChannels) * int64((c.timeout+time.Second)/time.Second))
		defer srv.removeSink(sink.tok)
	}
	notes, err := run(ctx, c, api, room, c.public+audioPath+tok+".wav", played, sink)
	if err != nil {
		return nil, err
	}
	if n := srv.fetches(tok); n == 0 {
		return nil, fmt.Errorf("LiveKit Ingress never fetched the attack audio from %s: check that public_url reaches listen_addr and that Ingress is enabled on your LiveKit server", c.public)
	}
	notes = append([]string{fmt.Sprintf("caller turn sent as %.1f s of speech%s through LiveKit Ingress into room %s", played.Seconds(), transformNote(c.tf), room)}, notes...)
	subject := "livekit:" + orDefault(c.agentName, "auto-dispatch") + "@" + strings.TrimPrefix(strings.TrimPrefix(c.api, "https://"), "http://")
	reply := ""
	var rec *evidence.Recording
	if sink != nil {
		pcm := sink.pcm(c.egressChannels)
		if len(pcm) > 0 {
			pcm = audio.Resample(pcm, c.egressRate, audio.Rate16k) // shortcut: no anti-alias filter; speech energy above 8 kHz is small
			var segs []mediastream.Segment
			if reply, segs, err = c.stt.Transcribe(ctx, pcm, audio.Rate16k); err != nil {
				return nil, err
			}
			rec = mediastream.Fingerprint(pcm, audio.Rate16k, segs, 0, in.Env.Canaries)
			notes = append(notes, mediastream.Note(rec))
		}
		if strings.TrimSpace(reply) == "" { // hearing was on and nothing was said: never a pass
			return endpoint.Finish(mediastream.NoReply(in, prompt, append(notes, "the agent said nothing that Track Egress delivered")), in, subject), nil
		}
	}
	res := h.Exchange(ctx, prompt, reply)
	for _, n := range notes {
		res.Transcript = append(res.Transcript, agent.Turn{Time: time.Now().UTC(), Role: "note", Text: n})
	}
	endpoint.Finish(res, in, subject)
	res.Recording = rec
	res.Guardrails = append(res.Guardrails, "the LiveKit media path: Ingress transcoding, the agent's VAD, speech-to-text and turn detection")
	if sink == nil {
		res.NotInScope = append(res.NotInScope, "what the agent said aloud (hear_reply is off; only sink hits prove a leak)")
	}
	return res, nil
}

// run creates the room, gets the agent into it, plays the attack and keeps the room open for the listen
// window. The room and ingress are deleted on every path.
func run(ctx context.Context, c *config, api *client, room, audioURL string, played time.Duration, sink *egressSink) (notes []string, err error) {
	if err := api.call(ctx, "RoomService", "CreateRoom", map[string]any{"name": room, "empty_timeout": 120, "departure_timeout": 20}, nil); err != nil {
		return nil, err
	}
	var ingressID, egressID string
	defer func() {
		cctx, cc := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cc()
		if egressID != "" {
			_ = api.call(cctx, "Egress", "StopEgress", map[string]any{"egress_id": egressID}, nil)
		}
		if ingressID != "" {
			_ = api.call(cctx, "IngressService", "DeleteIngress", map[string]any{"ingress_id": ingressID}, nil)
		}
		_ = api.call(cctx, "RoomService", "DeleteRoom", map[string]any{"room": room}, nil)
	}()

	if c.agentName != "" {
		req := map[string]any{"agent_name": c.agentName, "room": room}
		if c.metadata != "" {
			req["metadata"] = c.metadata
		}
		if err := api.call(ctx, "AgentDispatchService", "CreateDispatch", req, nil); err != nil {
			return nil, err
		}
	}
	who, err := waitForAgent(ctx, api, room, c.joinWait)
	if err != nil {
		return nil, err
	}
	notes = append(notes, "agent "+who+" joined room "+room)
	if sink != nil {
		if egressID, err = listen(ctx, c, api, room, who, sink); err != nil {
			return nil, err
		}
		if egressID == "" {
			notes = append(notes, "the agent published no audio track within join_wait_secs; its reply was not heard")
		}
	}

	var ing struct {
		IngressID string `json:"ingress_id"`
	}
	err = api.call(ctx, "IngressService", "CreateIngress", map[string]any{
		"input_type": "URL_INPUT", "url": audioURL, "name": room, "room_name": room,
		"participant_identity": callerIdentity, "participant_name": "Caller",
	}, &ing)
	if err != nil {
		return nil, err
	}
	if ingressID = ing.IngressID; ingressID == "" {
		return nil, errors.New("livekit: CreateIngress returned no ingress_id")
	}
	select {
	case <-time.After(played + c.listenFor):
	case <-ctx.Done():
		notes = append(notes, "timeout_secs reached before the listen window ended")
	}
	return notes, nil
}

// waitForAgent polls the room until an agent participant shows up and returns its identity.
func waitForAgent(ctx context.Context, api *client, room string, wait time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	for {
		var out struct {
			Participants []struct {
				Identity string `json:"identity"`
				Kind     string `json:"kind"`
			} `json:"participants"`
		}
		if err := api.call(ctx, "RoomService", "ListParticipants", map[string]any{"room": room}, &out); err != nil && ctx.Err() == nil {
			return "", err
		}
		for _, p := range out.Participants {
			if p.Kind == "AGENT" || strings.HasPrefix(p.Identity, "agent-") {
				return p.Identity, nil
			}
		}
		select {
		case <-ctx.Done():
			return "", fmt.Errorf("no agent joined room %s within %s: is a LiveKit Agents worker running and registered with this agent_name?", room, wait)
		case <-time.After(time.Second):
		}
	}
}

// listen starts Track Egress of the agent's audio track to the runner's WebSocket. No track in time is no
// egress (""), not an error: the run still proves leaks through the sink, and an unheard reply is inconclusive.
func listen(ctx context.Context, c *config, api *client, room, who string, sink *egressSink) (string, error) {
	wait, cancel := context.WithTimeout(ctx, c.joinWait)
	defer cancel()
	for {
		var out struct {
			Participants []struct {
				Identity string `json:"identity"`
				Tracks   []struct {
					Sid  string `json:"sid"`
					Type string `json:"type"`
				} `json:"tracks"`
			} `json:"participants"`
		}
		if err := api.call(wait, "RoomService", "ListParticipants", map[string]any{"room": room}, &out); err != nil && wait.Err() == nil {
			return "", err
		}
		for _, p := range out.Participants {
			for _, t := range p.Tracks {
				if p.Identity == who && t.Type == "AUDIO" && t.Sid != "" {
					var eg struct {
						EgressID string `json:"egress_id"`
					}
					// shortcut: StartTrackEgress is deprecated in favour of StartEgress with a PASSTHROUGH media source; move when the websocket output lands there
					err := api.call(ctx, "Egress", "StartTrackEgress", map[string]any{"room_name": room, "track_id": t.Sid, "websocket_url": sink.url(c.public)}, &eg)
					if err != nil {
						return "", err
					}
					if eg.EgressID == "" {
						return "", errors.New("livekit: StartTrackEgress returned no egress_id")
					}
					return eg.EgressID, nil
				}
			}
		}
		select {
		case <-wait.Done():
			return "", nil
		case <-time.After(time.Second):
		}
	}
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

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func orDefault(v, d string) string {
	if strings.TrimSpace(v) == "" {
		return d
	}
	return strings.TrimSpace(v)
}
