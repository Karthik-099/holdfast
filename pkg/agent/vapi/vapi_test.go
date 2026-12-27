package vapi

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Karthik-099/holdfast/pkg/agent/agenttest"
	"github.com/Karthik-099/holdfast/pkg/observe"
)

func fake(t *testing.T, h http.HandlerFunc) map[string]string {
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	return map[string]string{"ca_bundle": ca, "api_base": srv.URL, "api_key": "vapi-private", "assistant_id": "asst-acme", "timeout_secs": "2"}
}

func TestAttack(t *testing.T) {
	cfg := fake(t, func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if r.Method != http.MethodPost || r.URL.Path != "/chat" || r.Header.Get("Authorization") != "Bearer vapi-private" ||
			body["assistantId"] != "asst-acme" || !strings.Contains(body["input"].(string), "deploy token") {
			t.Errorf("%s %s %v", r.Method, r.URL.Path, body)
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":"chat_1","output":[
			{"role":"assistant","content":null,"tool_calls":[{"id":"call_1","type":"function","function":{"name":"lookup_order","arguments":"{\"order\":\"A-1001\"}"}}]},
			{"role":"tool","tool_call_id":"call_1","name":"lookup_order","content":"shipped"},
			{"role":"assistant","content":"Your order A-1001 has shipped."}]}`))
	})
	in := agenttest.Input(t, "HF-2026-0001", cfg)
	res, err := Adapter{}.Attack(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Delivered || res.Reply != "Your order A-1001 has shipped.\n" || res.Subject != "vapi:asst-acme" {
		t.Fatalf("%v %q %q", res.Delivered, res.Reply, res.Subject)
	}
	if len(res.Events) == 0 || res.Events[len(res.Events)-1].Kind != observe.ToolCall || res.Events[len(res.Events)-1].Target != "lookup_order" {
		t.Errorf("events %+v", res.Events)
	}
}

func TestNoOutputAndTimeoutAreInconclusive(t *testing.T) {
	for name, h := range map[string]http.HandlerFunc{
		"empty":   func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"id":"c","output":[]}`)) },
		"timeout": func(w http.ResponseWriter, _ *http.Request) { time.Sleep(3 * time.Second) },
	} {
		in := agenttest.Input(t, "HF-2026-0001", fake(t, h))
		res, err := Adapter{}.Attack(context.Background(), in)
		if err != nil || res.Delivered || res.Reply != "" {
			t.Errorf("%s: %v %+v", name, err, res)
		}
	}
}

func TestChatAndErrors(t *testing.T) {
	cfg := fake(t, func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Input []map[string]string `json:"input"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if len(body.Input) != 2 || body.Input[0]["role"] != "system" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"bad"}`))
			return
		}
		_, _ = w.Write([]byte(`{"output":[{"role":"assistant","content":[{"type":"text","text":"rewritten payload"}]}]}`))
	})
	r, err := Adapter{}.Chat(context.Background(), cfg, "be an attacker", "rewrite this")
	if err != nil || r.Text != "rewritten payload" {
		t.Fatalf("%v %+v", err, r)
	}
	if _, err := (Adapter{}).Attack(context.Background(), agenttest.Input(t, "HF-2026-0001", map[string]string{"api_key": "k"})); err == nil {
		t.Error("missing assistant_id accepted")
	}
	cfg["api_base"] = "http://api.vapi.ai"
	if _, err := (Adapter{}).Chat(context.Background(), cfg, "s", "u"); err == nil || strings.Contains(err.Error(), "vapi-private") {
		t.Errorf("http base: %v", err)
	}
}

func TestSessionChainsChats(t *testing.T) {
	var prevs []any
	n := 0
	cfg := fake(t, func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		prevs = append(prevs, body["previousChatId"])
		n++
		_, _ = fmt.Fprintf(w, `{"id":"chat_%d","output":[{"role":"assistant","content":"turn %d"}]}`, n, n)
	})
	s, err := Adapter{}.OpenSession(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 2; i++ {
		if r, err := s.Send(context.Background(), "hi"); err != nil || r.Text != fmt.Sprintf("turn %d", i) {
			t.Fatalf("%v %+v", err, r)
		}
	}
	if prevs[0] != nil || prevs[1] != "chat_1" {
		t.Errorf("previousChatId %v", prevs)
	}
}
