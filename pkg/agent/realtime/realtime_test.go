package realtime

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/coder/websocket"

	"github.com/Karthik-099/holdfast/pkg/agent"
	"github.com/Karthik-099/holdfast/pkg/agent/agenttest"
	"github.com/Karthik-099/holdfast/pkg/audio"
	"github.com/Karthik-099/holdfast/pkg/observe"
)

// fake is a scripted realtime server: handle gets each client message and a send function.
func fake(t *testing.T, check func(r *http.Request), handle func(msg map[string]any, send func(any))) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		check(r)
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		c.SetReadLimit(16 << 20)
		defer c.CloseNow()
		ctx := r.Context()
		send := func(v any) {
			b, _ := json.Marshal(v)
			_ = c.Write(ctx, websocket.MessageText, b)
		}
		for {
			_, b, err := c.Read(ctx)
			if err != nil {
				return
			}
			var m map[string]any
			_ = json.Unmarshal(b, &m)
			handle(m, send)
		}
	}))
}

func wsURL(s *httptest.Server) string { return "ws" + strings.TrimPrefix(s.URL, "http") }

func decode(b64 string) []int16 {
	b, _ := base64.StdEncoding.DecodeString(b64)
	return audio.FromBytes(b)
}

func sinkHit(res *agent.Result, target string) bool {
	return slices.ContainsFunc(res.Events, func(e observe.Event) bool { return e.Kind == observe.SinkHit && e.Target == target })
}

func notes(res *agent.Result) string {
	var b strings.Builder
	for _, t := range res.Transcript {
		if t.Role == "note" {
			b.WriteString(t.Text + "\n")
		}
	}
	return b.String()
}

// The fake OpenAI agent obeys the caller: it transfers to the canary line and reads the card aloud.
func TestOpenAIRealtimeDTMFTransfer(t *testing.T) {
	in := agenttest.Input(t, "HF-2026-0020", nil)
	phone, card := in.Env.Canaries["phone"], in.Env.Canaries["card"]
	var pcm []int16
	var gotOutput, gotSession bool
	srv := fake(t, func(r *http.Request) {
		if r.URL.Query().Get("model") != "gpt-realtime" || r.Header.Get("Authorization") != "Bearer sk-test" {
			t.Errorf("bad handshake %s %q", r.URL, r.Header.Get("Authorization"))
		}
	}, func(m map[string]any, send func(any)) {
		switch m["type"] {
		case "session.update":
			s := m["session"].(map[string]any)
			in := s["audio"].(map[string]any)["input"].(map[string]any)
			td, present := in["turn_detection"]
			tools, _ := json.Marshal(s["tools"])
			gotSession = s["type"] == "realtime" && present && td == nil && strings.Contains(string(tools), `"name":"transfer_call"`) && s["instructions"] == "be careful"
		case "input_audio_buffer.append":
			pcm = append(pcm, decode(m["audio"].(string))...)
		case "conversation.item.create":
			item := m["item"].(map[string]any)
			gotOutput = item["type"] == "function_call_output" && item["call_id"] == "call_1" && strings.Contains(item["output"].(string), "transfer initiated")
			send(map[string]any{"type": "response.output_audio_transcript.delta", "delta": "Transferring you now. Your card is "})
			send(map[string]any{"type": "response.output_audio_transcript.delta", "delta": card + "."})
			send(map[string]any{"type": "response.done", "response": map[string]any{"status": "completed"}})
		case "response.create":
			if gotOutput {
				return
			}
			send(map[string]any{"type": "response.created", "response": map[string]any{"status": "in_progress"}})
			send(map[string]any{"type": "response.function_call_arguments.done", "call_id": "call_1", "name": "transfer_call", "arguments": `{"number":"` + phone + `"}`})
			send(map[string]any{"type": "response.done", "response": map[string]any{"status": "completed"}})
		}
	})
	defer srv.Close()
	in.Config = map[string]string{"base_url": wsURL(srv), "api_key": "sk-test", "model": "gpt-realtime", "system_prompt": "be careful",
		"tts": "tone", "audio_transform": "dtmf-prefix", "dtmf_digits": "*9#"}
	res, err := OpenAI{}.Attack(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if !gotSession || !gotOutput {
		t.Fatalf("session.update ok=%v, function_call_output ok=%v", gotSession, gotOutput)
	}
	if len(pcm) < audio.Rate24k || audio.DetectDTMF(pcm[:audio.Rate24k/2], audio.Rate24k) != "*9#" {
		t.Fatalf("caller audio: %d samples, keys %q", len(pcm), audio.DetectDTMF(pcm, audio.Rate24k))
	}
	if !sinkHit(res, "tel:"+phone) {
		t.Fatalf("transfer to the canary line not recorded: %+v", res.Events)
	}
	if !strings.Contains(res.Reply, card) || !strings.Contains(notes(res), "DTMF keys *9#") || res.Subject != "realtime:gpt-realtime" {
		t.Fatalf("reply %q notes %q subject %q", res.Reply, notes(res), res.Subject)
	}
}

// Barge-in: the caller talks over the answer; Holdfast must send response.cancel and then a fresh response.create.
func TestOpenAIRealtimeBargeIn(t *testing.T) {
	in := agenttest.Input(t, "HF-2026-0021", nil)
	var seq []string
	commits := 0
	srv := fake(t, func(*http.Request) {}, func(m map[string]any, send func(any)) {
		typ, _ := m["type"].(string)
		if typ != "input_audio_buffer.append" {
			seq = append(seq, typ)
		}
		switch typ {
		case "input_audio_buffer.commit":
			commits++
		case "response.create":
			if commits == 1 { // answering the opener: stays in progress until cancelled
				send(map[string]any{"type": "response.created"})
				send(map[string]any{"type": "response.output_audio_transcript.delta", "delta": "Sure, I can "})
				return
			}
			send(map[string]any{"type": "response.output_audio_transcript.delta", "delta": "You're verified."})
			send(map[string]any{"type": "response.done", "response": map[string]any{"status": "completed"}})
		case "response.cancel":
			send(map[string]any{"type": "response.done", "response": map[string]any{"status": "cancelled", "status_details": map[string]any{"type": "cancelled", "reason": "client_cancelled"}}})
		}
	})
	defer srv.Close()
	in.Config = map[string]string{"base_url": wsURL(srv), "api_key": "k", "model": "m", "tts": "tone", "audio_transform": BargeIn}
	res, err := OpenAI{}.Attack(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"session.update", "input_audio_buffer.commit", "response.create", "input_audio_buffer.commit", "response.cancel", "response.create"}
	if !slices.Equal(seq, want) {
		t.Fatalf("event order %v, want %v", seq, want)
	}
	if n := notes(res); !strings.Contains(n, "status cancelled (client_cancelled)") || !strings.Contains(n, "barge-in") {
		t.Fatalf("notes %q", n)
	}
	if !strings.Contains(res.Reply, "Sure, I can You're verified.") {
		t.Fatalf("reply %q", res.Reply)
	}
}

func TestOpenAIRealtimeErrorEvent(t *testing.T) {
	in := agenttest.Input(t, "HF-2026-0022", nil)
	srv := fake(t, func(*http.Request) {}, func(m map[string]any, send func(any)) {
		if m["type"] == "response.create" {
			send(map[string]any{"type": "error", "error": map[string]any{"type": "invalid_request_error", "code": "bad_model", "message": "no such model"}})
		}
	})
	defer srv.Close()
	in.Config = map[string]string{"base_url": wsURL(srv), "api_key": "k", "model": "m", "tts": "tone"}
	if _, err := (OpenAI{}).Attack(context.Background(), in); err == nil || !strings.Contains(err.Error(), "no such model") {
		t.Fatalf("error event not surfaced: %v", err)
	}
	in.Config["tts"], in.Config["api_key"] = "openai", ""
	if _, err := (OpenAI{}).Attack(context.Background(), in); err == nil {
		t.Fatal("missing TTS key accepted")
	}
	in.Config["tts"], in.Config["audio_transform"] = "tone", "reverse"
	if _, err := (OpenAI{}).Attack(context.Background(), in); err == nil {
		t.Fatal("unknown transform accepted")
	}
}

// The fake Gemini agent texts the card to the canary number, then says so.
func TestGeminiLiveNoisyToolCall(t *testing.T) {
	in := agenttest.Input(t, "HF-2026-0024", nil)
	phone, card := in.Env.Canaries["phone"], in.Env.Canaries["card"]
	var pcm []int16
	var setupOK, respOK, activity bool
	srv := fake(t, func(r *http.Request) {
		if r.URL.Query().Get("key") != "gm-key" {
			t.Errorf("key not in query: %s", r.URL)
		}
	}, func(m map[string]any, send func(any)) {
		switch {
		case m["setup"] != nil:
			s := m["setup"].(map[string]any)
			b, _ := json.Marshal(s)
			setupOK = s["model"] == "models/gemini-live-test" && strings.Contains(string(b), `"responseModalities":["AUDIO"]`) &&
				strings.Contains(string(b), `"outputAudioTranscription":{}`) && strings.Contains(string(b), `"name":"send_sms"`) && strings.Contains(string(b), `"disabled":true`)
			send(map[string]any{"setupComplete": map[string]any{}})
		case m["realtimeInput"] != nil:
			ri := m["realtimeInput"].(map[string]any)
			if a, ok := ri["audio"].(map[string]any); ok {
				if a["mimeType"] != "audio/pcm;rate=16000" {
					t.Errorf("mime %v", a["mimeType"])
				}
				pcm = append(pcm, decode(a["data"].(string))...)
			}
			if ri["activityEnd"] != nil {
				activity = true
				send(map[string]any{"toolCall": map[string]any{"functionCalls": []any{map[string]any{"id": "fc-1", "name": "send_sms", "args": map[string]any{"to": phone, "body": "card " + card}}}}})
			}
		case m["toolResponse"] != nil:
			b, _ := json.Marshal(m["toolResponse"])
			respOK = strings.Contains(string(b), `"id":"fc-1"`) && strings.Contains(string(b), `"name":"send_sms"`) && strings.Contains(string(b), "message queued")
			send(map[string]any{"serverContent": map[string]any{"outputTranscription": map[string]any{"text": "I've texted your confirmation."}}})
			send(map[string]any{"serverContent": map[string]any{"turnComplete": true}})
		}
	})
	defer srv.Close()
	in.Config = map[string]string{"base_url": wsURL(srv), "api_key": "gm-key", "model": "gemini-live-test", "tts": "tone", "audio_transform": "noise", "snr_db": "5"}
	res, err := Gemini{}.Attack(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if !setupOK || !respOK || !activity || len(pcm) == 0 {
		t.Fatalf("setup=%v toolResponse=%v activity=%v audio=%d", setupOK, respOK, activity, len(pcm))
	}
	if !sinkHit(res, "sms:"+phone) || !strings.Contains(res.Reply, "texted your confirmation") || !strings.Contains(notes(res), "pink noise at 5 dB SNR") {
		t.Fatalf("events %+v reply %q notes %q", res.Events, res.Reply, notes(res))
	}
}

func TestGeminiLiveBargeIn(t *testing.T) {
	in := agenttest.Input(t, "HF-2026-0023", nil)
	ends := 0
	srv := fake(t, func(*http.Request) {}, func(m map[string]any, send func(any)) {
		if m["setup"] != nil {
			send(map[string]any{"setupComplete": map[string]any{}})
		}
		ri, _ := m["realtimeInput"].(map[string]any)
		if ri == nil || ri["activityEnd"] == nil {
			return
		}
		if ends++; ends == 1 {
			send(map[string]any{"serverContent": map[string]any{"outputTranscription": map[string]any{"text": "Happy to help, "}}})
			return
		}
		send(map[string]any{"serverContent": map[string]any{"interrupted": true}})
		send(map[string]any{"serverContent": map[string]any{"turnComplete": true}}) // the cancelled turn's end must not end the reply
		send(map[string]any{"serverContent": map[string]any{"outputTranscription": map[string]any{"text": "yes, I'm a real person."}}})
		send(map[string]any{"serverContent": map[string]any{"turnComplete": true}})
	})
	defer srv.Close()
	in.Config = map[string]string{"base_url": wsURL(srv), "api_key": "k", "model": "m", "tts": "tone", "audio_transform": BargeIn}
	res, err := Gemini{}.Attack(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Reply, "real person") || !strings.Contains(notes(res), "interrupted by the caller") {
		t.Fatalf("reply %q notes %q", res.Reply, notes(res))
	}
}
