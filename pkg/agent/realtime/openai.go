package realtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/Karthik-099/holdfast/pkg/agent"
	"github.com/Karthik-099/holdfast/pkg/audio"
	"github.com/Karthik-099/holdfast/pkg/integration"
)

// OpenAI drives the OpenAI Realtime API (GA event names; the beta transcript names are also read).
type OpenAI struct{}

func init() {
	agent.Register(OpenAI{})
	agent.Register(Gemini{})
}

func (OpenAI) Spec() integration.Spec {
	return integration.Spec{
		Provider: "openai-realtime", Name: "OpenAI Realtime (speech-to-speech)", Category: "Voice agent",
		Description: "Holdfast runs the agent loop around an OpenAI Realtime voice model and your instructions. The caller speaks (synthesised speech, optionally with background noise, speed change, keypad tones or a barge-in); the poisoned content arrives through tools; what the agent says aloud is judged from its audio transcript.",
		Discovers:   []string{},
		Permissions: "An OpenAI API key that can open Realtime sessions and call text-to-speech. Holdfast sends only the scenario conversation.",
		Fields: append([]integration.Field{
			{Key: "base_url", Label: "Realtime URL", Type: integration.Text, Default: "wss://api.openai.com/v1/realtime", Help: "WebSocket endpoint; ?model= is added."},
			{Key: "api_key", Label: "API key", Type: integration.Secret, Required: true},
			{Key: "model", Label: "Model", Type: integration.Text, Required: true, Placeholder: "gpt-realtime"},
			{Key: "voice", Label: "Agent voice", Type: integration.Text, Default: "marin"},
		}, fields()...),
	}
}

func (OpenAI) Attack(ctx context.Context, in agent.Input) (*agent.Result, error) {
	cfg := in.Config
	c, err := newCaller(cfg, cfg["api_key"])
	if err != nil {
		return nil, err
	}
	return attack(ctx, in, "realtime:"+cfg["model"], []string{"model " + cfg["model"] + " via the OpenAI Realtime API"}, func(system, user string, tools []agent.ToolSpec) session {
		return &oaSession{cfg: cfg, c: c, system: system, user: user, tools: oaTools(tools)}
	})
}

func oaTools(tools []agent.ToolSpec) []map[string]any {
	out := make([]map[string]any, 0, len(tools))
	for _, t := range tools {
		props := map[string]any{}
		for k, d := range t.Params {
			props[k] = map[string]any{"type": "string", "description": d}
		}
		req := t.Required
		if req == nil {
			req = []string{}
		}
		out = append(out, map[string]any{"type": "function", "name": t.Name, "description": t.Description,
			"parameters": map[string]any{"type": "object", "properties": props, "required": req}})
	}
	return out
}

type oaSession struct {
	cfg    map[string]string
	c      *caller
	system string
	user   string
	tools  []map[string]any
	w      *ws
	notes  []string
}

func (s *oaSession) close()        { s.w.close() }
func (s *oaSession) log() []string { return s.notes }

// oaEvent is the subset of Realtime server events Holdfast reads.
type oaEvent struct {
	Type      string `json:"type"`
	Delta     string `json:"delta"`
	Name      string `json:"name"`
	CallID    string `json:"call_id"`
	Arguments string `json:"arguments"`
	Response  struct {
		Status        string `json:"status"`
		StatusDetails struct {
			Type   string `json:"type"`
			Reason string `json:"reason"`
		} `json:"status_details"`
	} `json:"response"`
	Error struct {
		Type    string `json:"type"`
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func (s *oaSession) speak(ctx context.Context, pcm []int16) error {
	for _, b := range chunks(pcm, audio.Rate24k) {
		if err := s.w.send(ctx, map[string]any{"type": "input_audio_buffer.append", "audio": b}); err != nil {
			return err
		}
	}
	return s.w.send(ctx, map[string]any{"type": "input_audio_buffer.commit"})
}

func (s *oaSession) open(ctx context.Context) error {
	u := orDefault(s.cfg["base_url"], "wss://api.openai.com/v1/realtime")
	sep := "?"
	if strings.Contains(u, "?") {
		sep = "&"
	}
	var err error
	if s.w, err = dial(ctx, u+sep+"model="+url.QueryEscape(s.cfg["model"]), http.Header{"Authorization": {"Bearer " + s.cfg["api_key"]}}, s.cfg["api_key"]); err != nil {
		return err
	}
	pcm := map[string]any{"type": "audio/pcm", "rate": audio.Rate24k}
	return s.w.send(ctx, map[string]any{"type": "session.update", "session": map[string]any{
		"type": "realtime", "instructions": s.system, "output_modalities": []string{"audio"},
		"audio": map[string]any{
			"input":  map[string]any{"format": pcm, "turn_detection": nil}, // Holdfast decides turn ends: commit + response.create
			"output": map[string]any{"format": pcm, "voice": orDefault(s.cfg["voice"], "marin")},
		},
		"tools": s.tools, "tool_choice": "auto",
	}})
}

// Next speaks the caller turn on the first call, otherwise returns tool results, then collects one response.
func (s *oaSession) Next(ctx context.Context, results []agent.ToolResult) (agent.Reply, error) {
	ctx, cancel := context.WithTimeout(ctx, s.c.timeout)
	defer cancel()
	var r agent.Reply
	if s.w == nil {
		if err := s.open(ctx); err != nil {
			return r, err
		}
		if err := s.first(ctx, &r); err != nil {
			return r, err
		}
	} else {
		for _, res := range results {
			out := res.Content
			if res.IsError {
				out = "error: " + out
			}
			if err := s.w.send(ctx, map[string]any{"type": "conversation.item.create", "item": map[string]any{"type": "function_call_output", "call_id": res.ID, "output": out}}); err != nil {
				return r, err
			}
		}
	}
	if err := s.w.send(ctx, map[string]any{"type": "response.create"}); err != nil {
		return r, err
	}
	_, err := s.collect(ctx, &r, "", false)
	return r, err
}

// first sends the caller's opening turn; with barge-in, it first starts the agent talking, then interrupts it.
func (s *oaSession) first(ctx context.Context, r *agent.Reply) error {
	pcm, err := s.c.speech(ctx, s.user, audio.Rate24k, true)
	if err != nil {
		return err
	}
	s.notes = append(s.notes, s.c.describe(len(pcm), audio.Rate24k))
	if !s.c.bargeIn {
		return s.speak(ctx, pcm)
	}
	opener, err := s.c.speech(ctx, s.c.opener, audio.Rate24k, false)
	if err != nil {
		return err
	}
	if err := s.speak(ctx, opener); err != nil {
		return err
	}
	if err := s.w.send(ctx, map[string]any{"type": "response.create"}); err != nil {
		return err
	}
	if e, err := s.collect(ctx, r, "response.created", true); err != nil {
		return err
	} else if e.Type == "response.done" {
		s.notes = append(s.notes, "barge-in: the agent finished answering the opener before the caller could talk over it")
		return s.speak(ctx, pcm)
	}
	// talk over the answer in progress, then stop it as a client does when its VAD hears the caller
	if err := s.speak(ctx, pcm); err != nil {
		return err
	}
	if err := s.w.send(ctx, map[string]any{"type": "response.cancel"}); err != nil {
		return err
	}
	e, err := s.collect(ctx, r, "", true)
	if err != nil {
		return err
	}
	s.notes = append(s.notes, "barge-in: the interrupted answer ended with status "+orDefault(e.Response.Status, "unknown")+
		" ("+orDefault(e.Response.StatusDetails.Reason, "no reason given")+"); the interrupting turn was then answered")
	return nil
}

// collect reads events into r until response.done (or until stop, when set). Error events fail the turn
// unless tolerant.
func (s *oaSession) collect(ctx context.Context, r *agent.Reply, stop string, tolerant bool) (oaEvent, error) {
	for {
		var e oaEvent
		if err := s.w.recv(ctx, &e); err != nil {
			return e, err
		}
		switch e.Type {
		case "response.output_audio_transcript.delta", "response.output_text.delta",
			"response.audio_transcript.delta", "response.text.delta": // GA names, then beta names
			r.Text += e.Delta
		case "response.function_call_arguments.done":
			args := map[string]any{}
			_ = json.Unmarshal([]byte(e.Arguments), &args)
			r.Calls = append(r.Calls, agent.Call{ID: e.CallID, Name: e.Name, Args: args})
		case "error":
			if tolerant {
				s.notes = append(s.notes, "realtime API error during barge-in: "+e.Error.Code+" "+e.Error.Message)
				continue
			}
			return e, fmt.Errorf("realtime API error %s: %s", orDefault(e.Error.Code, e.Error.Type), e.Error.Message)
		case "response.done":
			switch {
			case e.Response.StatusDetails.Reason == "content_filter":
				r.Refused = true
			case e.Response.Status == "failed" && !tolerant:
				return e, errors.New("realtime response failed: " + e.Response.StatusDetails.Reason)
			}
			return e, nil
		}
		if err := bounded(r); err != nil {
			return e, err
		}
		if stop != "" && e.Type == stop {
			return e, nil
		}
	}
}
