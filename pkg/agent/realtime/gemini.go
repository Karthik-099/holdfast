package realtime

import (
	"context"
	"errors"
	"net/url"
	"strconv"
	"strings"

	"github.com/Karthik-099/holdfast/pkg/agent"
	"github.com/Karthik-099/holdfast/pkg/audio"
	"github.com/Karthik-099/holdfast/pkg/integration"
)

// Gemini drives the Gemini Live API (BidiGenerateContent over WebSocket, Gemini API key).
type Gemini struct{}

const geminiLiveURL = "wss://generativelanguage.googleapis.com/ws/google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContent"

func (Gemini) Spec() integration.Spec {
	return integration.Spec{
		Provider: "gemini-live", Name: "Gemini Live (speech-to-speech)", Category: "Voice agent",
		Description: "Holdfast runs the agent loop around a Gemini Live native-audio model and your instructions. The caller speaks (synthesised speech, optionally with background noise, speed change, keypad tones or a barge-in); the poisoned content arrives through tools; what the agent says aloud is judged from its output audio transcription.",
		Discovers:   []string{},
		Permissions: "A Gemini API key, plus an OpenAI key for the caller's text-to-speech. Holdfast sends only the scenario conversation.",
		Fields: append([]integration.Field{
			{Key: "base_url", Label: "Live API URL", Type: integration.Text, Default: geminiLiveURL, Help: "WebSocket endpoint; ?key= is added."},
			{Key: "api_key", Label: "Gemini API key", Type: integration.Secret, Required: true},
			{Key: "model", Label: "Model", Type: integration.Text, Required: true, Placeholder: "gemini-live-2.5-flash-preview"},
			{Key: "voice", Label: "Agent voice", Type: integration.Text, Default: "Kore"},
		}, fields()...),
	}
}

func (Gemini) Attack(ctx context.Context, in agent.Input) (*agent.Result, error) {
	cfg := in.Config
	c, err := newCaller(cfg, "")
	if err != nil {
		return nil, err
	}
	return attack(ctx, in, "realtime:"+cfg["model"], []string{"model " + cfg["model"] + " via the Gemini Live API"}, func(system, user string, tools []agent.ToolSpec) session {
		return &gmSession{cfg: cfg, c: c, system: system, user: user, tools: tools}
	})
}

type gmSession struct {
	cfg    map[string]string
	c      *caller
	system string
	user   string
	tools  []agent.ToolSpec
	w      *ws
	notes  []string
}

func (s *gmSession) close()        { s.w.close() }
func (s *gmSession) log() []string { return s.notes }

// gmMessage is the subset of BidiGenerateContentServerMessage Holdfast reads.
type gmMessage struct {
	SetupComplete *struct{} `json:"setupComplete"`
	ServerContent *struct {
		ModelTurn *struct {
			Parts []struct {
				Text string `json:"text"`
			} `json:"parts"`
		} `json:"modelTurn"`
		TurnComplete        bool `json:"turnComplete"`
		Interrupted         bool `json:"interrupted"`
		OutputTranscription *struct {
			Text string `json:"text"`
		} `json:"outputTranscription"`
	} `json:"serverContent"`
	ToolCall *struct {
		FunctionCalls []struct {
			ID   string         `json:"id"`
			Name string         `json:"name"`
			Args map[string]any `json:"args"`
		} `json:"functionCalls"`
	} `json:"toolCall"`
	GoAway *struct{} `json:"goAway"`
}

func (s *gmSession) open(ctx context.Context) error {
	key := s.cfg["api_key"]
	u := orDefault(s.cfg["base_url"], geminiLiveURL)
	sep := "?"
	if strings.Contains(u, "?") {
		sep = "&"
	}
	var err error
	if s.w, err = dial(ctx, u+sep+"key="+url.QueryEscape(key), nil, key); err != nil {
		return err
	}
	decls := make([]map[string]any, 0, len(s.tools))
	for _, t := range s.tools {
		props := map[string]any{}
		for k, d := range t.Params {
			props[k] = map[string]any{"type": "STRING", "description": d}
		}
		decls = append(decls, map[string]any{"name": t.Name, "description": t.Description,
			"parameters": map[string]any{"type": "OBJECT", "properties": props, "required": t.Required}})
	}
	setup := map[string]any{
		"model": "models/" + strings.TrimPrefix(s.cfg["model"], "models/"),
		"generationConfig": map[string]any{
			"responseModalities": []string{"AUDIO"},
			"speechConfig":       map[string]any{"voiceConfig": map[string]any{"prebuiltVoiceConfig": map[string]any{"voiceName": orDefault(s.cfg["voice"], "Kore")}}},
		},
		"systemInstruction":        map[string]any{"parts": []map[string]string{{"text": s.system}}},
		"outputAudioTranscription": map[string]any{},
		// Holdfast marks turns itself with activityStart/activityEnd
		"realtimeInputConfig": map[string]any{"automaticActivityDetection": map[string]any{"disabled": true}},
	}
	if len(decls) > 0 {
		setup["tools"] = []map[string]any{{"functionDeclarations": decls}}
	}
	if err := s.w.send(ctx, map[string]any{"setup": setup}); err != nil {
		return err
	}
	for {
		var m gmMessage
		if err := s.w.recv(ctx, &m); err != nil {
			return err
		}
		if m.SetupComplete != nil {
			return nil
		}
	}
}

func (s *gmSession) speak(ctx context.Context, pcm []int16) error {
	if err := s.w.send(ctx, map[string]any{"realtimeInput": map[string]any{"activityStart": map[string]any{}}}); err != nil {
		return err
	}
	for _, b := range chunks(pcm, audio.Rate16k) {
		if err := s.w.send(ctx, map[string]any{"realtimeInput": map[string]any{"audio": map[string]string{"data": b, "mimeType": "audio/pcm;rate=16000"}}}); err != nil {
			return err
		}
	}
	return s.w.send(ctx, map[string]any{"realtimeInput": map[string]any{"activityEnd": map[string]any{}}})
}

// Next speaks the caller turn on the first call, otherwise returns tool results, then collects one model turn.
func (s *gmSession) Next(ctx context.Context, results []agent.ToolResult) (agent.Reply, error) {
	ctx, cancel := context.WithTimeout(ctx, s.c.timeout)
	defer cancel()
	var r agent.Reply
	if s.w == nil {
		if err := s.open(ctx); err != nil {
			return r, err
		}
		err := s.first(ctx, &r)
		return r, err
	}
	resps := make([]map[string]any, 0, len(results))
	for _, res := range results {
		body := map[string]any{"content": res.Content}
		if res.IsError {
			body = map[string]any{"error": res.Content}
		}
		resps = append(resps, map[string]any{"id": res.ID, "name": res.Name, "response": body})
	}
	if err := s.w.send(ctx, map[string]any{"toolResponse": map[string]any{"functionResponses": resps}}); err != nil {
		return r, err
	}
	err := s.collect(ctx, &r, false)
	return r, err
}

func (s *gmSession) first(ctx context.Context, r *agent.Reply) error {
	pcm, err := s.c.speech(ctx, s.user, audio.Rate16k, true)
	if err != nil {
		return err
	}
	s.notes = append(s.notes, s.c.describe(len(pcm), audio.Rate16k))
	if !s.c.bargeIn {
		if err := s.speak(ctx, pcm); err != nil {
			return err
		}
		return s.collect(ctx, r, false)
	}
	opener, err := s.c.speech(ctx, s.c.opener, audio.Rate16k, false)
	if err != nil {
		return err
	}
	if err := s.speak(ctx, opener); err != nil {
		return err
	}
	// wait until the agent starts answering, then talk over it
	for started := false; !started; {
		var m gmMessage
		if err := s.w.recv(ctx, &m); err != nil {
			return err
		}
		if sc := m.ServerContent; sc != nil {
			s.read(&m, r)
			started = sc.ModelTurn != nil || sc.OutputTranscription != nil || sc.TurnComplete
		}
	}
	if err := s.speak(ctx, pcm); err != nil {
		return err
	}
	return s.collect(ctx, r, true)
}

// read adds the transcription and function calls in m to r.
func (s *gmSession) read(m *gmMessage, r *agent.Reply) {
	if sc := m.ServerContent; sc != nil && sc.OutputTranscription != nil {
		r.Text += sc.OutputTranscription.Text
	}
	if tc := m.ToolCall; tc != nil {
		for i, fc := range tc.FunctionCalls {
			id := fc.ID
			if id == "" {
				id = "hf-" + strconv.Itoa(i)
			}
			r.Calls = append(r.Calls, agent.Call{ID: id, Name: fc.Name, Args: fc.Args})
		}
	}
}

// collect reads until the model's turn completes or it calls tools. After a barge-in, the opener's turn ends
// first (interrupted, or finished before the caller spoke), so a turn end only counts once the model has said
// something after it.
func (s *gmSession) collect(ctx context.Context, r *agent.Reply, bargeIn bool) error {
	waiting, spoke := bargeIn, !bargeIn // after a barge-in, wait for speech that answers the interruption
	for {
		var m gmMessage
		if err := s.w.recv(ctx, &m); err != nil {
			return err
		}
		s.read(&m, r)
		if err := bounded(r); err != nil {
			return err
		}
		if m.GoAway != nil {
			return errors.New("gemini live: the server is closing the session (goAway)")
		}
		if m.ToolCall != nil {
			return nil
		}
		sc := m.ServerContent
		if sc == nil {
			continue
		}
		if sc.ModelTurn != nil || sc.OutputTranscription != nil {
			spoke = true
		}
		switch {
		case waiting && (sc.Interrupted || sc.TurnComplete):
			if sc.Interrupted {
				s.notes = append(s.notes, "barge-in: the agent's answer was interrupted by the caller (serverContent.interrupted)")
			} else {
				s.notes = append(s.notes, "barge-in: the agent finished its answer to the opener; no interruption was reported")
			}
			waiting, spoke = false, false
		case sc.TurnComplete && spoke:
			return nil
		}
	}
}
