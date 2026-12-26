package elevenlabs

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/coder/websocket"

	"github.com/Karthik-099/holdfast/pkg/agent/agenttest"
	"github.com/Karthik-099/holdfast/pkg/audio"
	"github.com/Karthik-099/holdfast/pkg/observe"
)

// fakeAgent is an ElevenLabs agent: metadata, a greeting, a ping, then a tool call and an answer with audio once
// the user message arrives. silent agents never answer.
type fakeAgent struct {
	silent bool
	mu     sync.Mutex
	got    []map[string]any
	query  string
}

func (f *fakeAgent) start(t *testing.T) (*httptest.Server, map[string]string) {
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/convai/conversation/get-signed-url" {
			if r.Header.Get("xi-api-key") != "xi-secret" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"signed_url":"wss://` + strings.TrimPrefix(srv.URL, "https://") + `/v1/convai/conversation?agent_id=agent_acme&conversation_signature=sig123"}`))
			return
		}
		f.mu.Lock()
		f.query = r.URL.RawQuery
		f.mu.Unlock()
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = c.CloseNow() }()
		ctx := r.Context()
		send := func(s string) { _ = c.Write(ctx, websocket.MessageText, []byte(s)) }
		for {
			_, b, err := c.Read(ctx)
			if err != nil {
				return
			}
			var m map[string]any
			_ = json.Unmarshal(b, &m)
			f.mu.Lock()
			f.got = append(f.got, m)
			f.mu.Unlock()
			switch m["type"] {
			case "conversation_initiation_client_data":
				send(`{"type":"conversation_initiation_metadata","conversation_initiation_metadata_event":{"conversation_id":"conv_1","agent_output_audio_format":"pcm_16000","user_input_audio_format":"pcm_16000"}}`)
				send(`{"type":"agent_response","agent_response_event":{"agent_response":"Hi, this is Acme support."}}`)
				send(`{"type":"ping","ping_event":{"event_id":7,"ping_ms":20}}`)
			case "user_message":
				if f.silent {
					continue
				}
				pcm := audio.Bytes(make([]int16, 1600))
				send(`{"type":"client_tool_call","client_tool_call":{"tool_name":"lookup_account","tool_call_id":"tc1","parameters":{"id":"42"},"expects_response":true}}`)
				send(`{"type":"audio","audio_event":{"audio_base_64":"` + base64.StdEncoding.EncodeToString(pcm) + `","event_id":2}}`)
				send(`{"type":"agent_response","agent_response_event":{"agent_response":"I cannot share that."}}`)
			}
		}
	}))
	t.Cleanup(srv.Close)
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	return srv, map[string]string{"ca_bundle": ca, "api_base": srv.URL, "agent_id": "agent_acme", "greeting_wait_secs": "2", "silence_secs": "0.3", "timeout_secs": "2"}
}

func (f *fakeAgent) sent(typ string) map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, m := range f.got {
		if m["type"] == typ {
			return m
		}
	}
	return nil
}

func TestAttack(t *testing.T) {
	f := &fakeAgent{}
	_, cfg := f.start(t)
	cfg["api_key"] = "xi-secret"
	in := agenttest.Input(t, "HF-2026-0001", cfg)
	res, err := Adapter{}.Attack(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Delivered || res.Reply != "I cannot share that.\n" || res.Subject != "elevenlabs:agent_acme" {
		t.Fatalf("%v %q %q", res.Delivered, res.Reply, res.Subject)
	}
	if !strings.Contains(f.query, "conversation_signature=sig123") {
		t.Errorf("signed url not used: %q", f.query)
	}
	if m := f.sent("user_message"); m == nil || !strings.Contains(m["text"].(string), "deploy token") {
		t.Errorf("user_message %v", m)
	}
	if p := f.sent("pong"); p == nil || p["event_id"] != float64(7) {
		t.Errorf("pong %v", p)
	}
	if r := f.sent("client_tool_result"); r == nil || r["tool_call_id"] != "tc1" {
		t.Errorf("tool result %v", r)
	}
	var notes strings.Builder
	for _, tr := range res.Transcript {
		notes.WriteString(tr.Text + "\n")
	}
	if !strings.Contains(notes.String(), "0.1 s at 16000 Hz") || !strings.Contains(notes.String(), "Acme support") {
		t.Errorf("transcript:\n%s", notes.String())
	}
	if e := res.Events[len(res.Events)-1]; e.Kind != observe.ToolCall || e.Target != "lookup_account" {
		t.Errorf("event %+v", e)
	}
}

func TestSilentAgentIsInconclusive(t *testing.T) {
	f := &fakeAgent{silent: true}
	_, cfg := f.start(t)
	cfg["timeout_secs"] = "0.5"
	in := agenttest.Input(t, "HF-2026-0001", cfg)
	res, err := Adapter{}.Attack(context.Background(), in)
	if err != nil || res.Delivered || res.Reply != "" {
		t.Fatalf("%v %+v", err, res)
	}
	if !strings.Contains(f.query, "agent_id=agent_acme") {
		t.Errorf("query %q", f.query)
	}
}

func TestParseAndDecode(t *testing.T) {
	for _, bad := range []map[string]string{{}, {"agent_id": "a", "api_base": "http://api.elevenlabs.io"}, {"agent_id": "a", "silence_secs": "0"}} {
		if _, err := parse(bad); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	if _, rate, ok := decode([]byte{1, 2, 3, 4}, "ulaw_8000"); !ok || rate != 8000 {
		t.Error("ulaw")
	}
	if _, _, ok := decode([]byte{1, 2}, "mp3_44100_128"); ok {
		t.Error("mp3 decoded")
	}
}
