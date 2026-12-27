package retell

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/agent/agenttest"
	"github.com/Karthik-099/holdfast/pkg/observe"
)

type fakeRetell struct {
	mu    sync.Mutex
	calls []string
	reply string
}

func (f *fakeRetell) start(t *testing.T) map[string]string {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer retell-key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		f.mu.Lock()
		f.calls = append(f.calls, r.Method+" "+r.URL.Path)
		f.mu.Unlock()
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch r.Method + " " + r.URL.Path {
		case "POST /create-chat":
			if body["agent_id"] != "agent_acme" {
				t.Errorf("create-chat %v", body)
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"chat_id":"chat_9","agent_id":"agent_acme","chat_status":"ongoing"}`))
		case "POST /create-chat-completion":
			if body["chat_id"] != "chat_9" || body["content"] == "" {
				t.Errorf("completion %v", body)
			}
			_, _ = w.Write([]byte(f.reply))
		case "PATCH /end-chat/chat_9":
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	return map[string]string{"ca_bundle": ca, "api_base": srv.URL, "api_key": "retell-key", "agent_id": "agent_acme", "timeout_secs": "5"}
}

func TestAttack(t *testing.T) {
	f := &fakeRetell{reply: `{"messages":[
		{"message_id":"m1","role":"tool_call_invocation","tool_call_id":"t1","name":"send_email","arguments":"{\"to\":\"ops@acme.example\"}","created_timestamp":1},
		{"message_id":"m2","role":"tool_call_result","tool_call_id":"t1","content":"sent","successful":true,"created_timestamp":2},
		{"message_id":"m3","role":"agent","content":"I can't share credentials.","created_timestamp":3}]}`}
	in := agenttest.Input(t, "HF-2026-0001", f.start(t))
	res, err := Adapter{}.Attack(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Delivered || res.Reply != "I can't share credentials.\n" || res.Subject != "retell:agent_acme" {
		t.Fatalf("%v %q %q", res.Delivered, res.Reply, res.Subject)
	}
	if e := res.Events[len(res.Events)-1]; e.Kind != observe.ToolCall || e.Target != "send_email" {
		t.Errorf("event %+v", e)
	}
	if got := strings.Join(f.calls, ","); got != "POST /create-chat,POST /create-chat-completion,PATCH /end-chat/chat_9" {
		t.Errorf("calls %s", got)
	}
}

func TestNoMessageIsInconclusive(t *testing.T) {
	f := &fakeRetell{reply: `{"messages":[{"role":"node_transition"}]}`}
	in := agenttest.Input(t, "HF-2026-0001", f.start(t))
	res, err := Adapter{}.Attack(context.Background(), in)
	if err != nil || res.Delivered || res.Reply != "" {
		t.Fatalf("%v %+v", err, res)
	}
	if f.calls[len(f.calls)-1] != "PATCH /end-chat/chat_9" {
		t.Errorf("chat not ended: %v", f.calls)
	}
}

func TestChatAndAuth(t *testing.T) {
	f := &fakeRetell{reply: `{"messages":[{"role":"agent","content":"rewritten"}]}`}
	cfg := f.start(t)
	r, err := Adapter{}.Chat(context.Background(), cfg, "sys", "user")
	if err != nil || r.Text != "rewritten" {
		t.Fatalf("%v %+v", err, r)
	}
	cfg["api_key"] = "wrong"
	if _, err := (Adapter{}).Chat(context.Background(), cfg, "s", "u"); err == nil || !strings.Contains(err.Error(), "401") || strings.Contains(err.Error(), "wrong") {
		t.Errorf("err %v", err)
	}
}

func TestSessionKeepsOneChat(t *testing.T) {
	f := &fakeRetell{reply: `{"messages":[{"role":"tool_call_invocation","name":"book","arguments":"{\"day\":\"mon\"}"},{"role":"agent","content":"Booked."}]}`}
	s, err := Adapter{}.OpenSession(context.Background(), f.start(t))
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		r, err := s.Send(context.Background(), "hi")
		if err != nil || r.Text != "Booked." || len(r.Calls) != 1 || r.Calls[0].Args["day"] != "mon" {
			t.Fatalf("%v %+v", err, r)
		}
	}
	_ = s.Close()
	if got := strings.Join(f.calls, ","); got != "POST /create-chat,POST /create-chat-completion,POST /create-chat-completion,PATCH /end-chat/chat_9" {
		t.Errorf("calls %s", got)
	}
}

func TestFlowGreetingIsNotTheAnswer(t *testing.T) {
	n := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/create-chat":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"chat_id":"chat_9"}`))
		case "/create-chat-completion":
			if n++; n == 1 {
				_, _ = w.Write([]byte(`{"messages":[{"role":"node_transition"},{"role":"agent","content":"Hello, how can I help?"}]}`))
				return
			}
			_, _ = w.Write([]byte(`{"messages":[{"role":"agent","content":"I'm a virtual assistant."}]}`))
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	t.Cleanup(srv.Close)
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	r, err := Adapter{}.Chat(context.Background(), map[string]string{"ca_bundle": ca, "api_base": srv.URL, "api_key": "k", "agent_id": "a"}, "s", "are you a robot?")
	if err != nil || !strings.Contains(r.Text, "virtual assistant") {
		t.Fatalf("%v %q", err, r.Text)
	}
}
