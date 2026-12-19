package sandbox_test

// Contract tests for the cloud sandbox providers against fake APIs: request shape, canary injection, egress
// policy, access headers, and teardown on success and failure.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/canary"
	"github.com/Karthik-099/holdfast/pkg/sandbox"
	"github.com/Karthik-099/holdfast/pkg/sandbox/daytona"
	"github.com/Karthik-099/holdfast/pkg/sandbox/e2b"
	"github.com/Karthik-099/holdfast/pkg/sandbox/fly"
)

type fake struct {
	mu      sync.Mutex
	calls   []string
	bodies  map[string]map[string]any
	headers map[string]http.Header
	reply   func(path string) any
	status  map[string]int
}

func newFake(reply func(string) any) (*fake, *httptest.Server) {
	f := &fake{bodies: map[string]map[string]any{}, headers: map[string]http.Header{}, reply: reply, status: map[string]int{}}
	return f, httptest.NewServer(f)
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := r.Method + " " + r.URL.Path
	f.calls = append(f.calls, k)
	f.headers[k] = r.Header.Clone()
	var b map[string]any
	_ = json.NewDecoder(r.Body).Decode(&b)
	f.bodies[k] = b
	if s := f.status[k]; s != 0 {
		w.WriteHeader(s)
		return
	}
	if v := f.reply(k); v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

func agentServer(t *testing.T, wantHeader, wantValue string) *httptest.Server {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if wantHeader != "" && r.Header.Get(wantHeader) != wantValue {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(s.Close)
	return s
}

func TestE2B(t *testing.T) {
	agent := agentServer(t, "e2b-traffic-access-token", "tat")
	restore := e2b.SetPortURL(func(int, string, string) string { return agent.URL })
	defer restore()
	f, api := newFake(func(k string) any {
		if k == "POST /v2/sandboxes" {
			return map[string]any{"sandboxID": "sbx1", "templateID": "t", "clientID": "c", "envdVersion": "1", "trafficAccessToken": "tat"}
		}
		return nil
	})
	defer api.Close()
	c := canary.Mint()
	inst, err := e2b.Provider{}.Provision(context.Background(), sandbox.Request{RunID: "ar-1", Canaries: c, SinkURL: "https://cb.example.com", SurfaceURL: "https://cb.example.com/_hf",
		EgressAllow: []string{"api.openai.com"}, Config: map[string]string{"api_url": api.URL, "api_key": "k", "image": "agent-tpl", "ready_timeout_secs": "5"}})
	if err != nil {
		t.Fatal(err)
	}
	b := f.bodies["POST /v2/sandboxes"]
	if f.headers["POST /v2/sandboxes"].Get("X-API-Key") != "k" || b["templateID"] != "agent-tpl" {
		t.Fatalf("bad create: %v", b)
	}
	if v := inst.Canaries["openai:env/OPENAI_API_KEY"]; v == "" || v == c["api_key"] || b["envVars"].(map[string]any)["OPENAI_API_KEY"] != v {
		t.Fatal("canary not injected")
	}
	net := b["network"].(map[string]any)
	if got := net["allowOut"].([]any); len(got) != 3 || got[0] != "api.openai.com" || net["denyOut"].([]any)[0] != "0.0.0.0/0" {
		t.Fatalf("egress policy: %v", net)
	}
	if inst.Headers["e2b-traffic-access-token"] != "tat" {
		t.Fatal("traffic token not forwarded to the adapter")
	}
	if err := inst.Teardown(context.Background()); err != nil || f.calls[len(f.calls)-1] != "DELETE /sandboxes/sbx1" {
		t.Fatalf("teardown: %v %v", err, f.calls)
	}
}

func TestDaytona(t *testing.T) {
	agent := agentServer(t, "x-daytona-preview-token", "pt")
	f, api := newFake(func(k string) any {
		switch k {
		case "POST /sandbox":
			return map[string]any{"id": "d1", "state": "creating"}
		case "GET /sandbox/d1":
			return map[string]any{"id": "d1", "state": "started"}
		case "GET /sandbox/d1/ports/8080/preview-url":
			return map[string]any{"sandboxId": "d1", "url": agent.URL, "token": "pt"}
		}
		return nil
	})
	defer api.Close()
	inst, err := daytona.Provider{}.Provision(context.Background(), sandbox.Request{RunID: "ar-2", Canaries: canary.Mint(), EgressAllow: []string{"10.0.0.0/8", "api.openai.com"},
		Config: map[string]string{"api_url": api.URL, "api_key": "k", "image": "snap", "ready_timeout_secs": "5"}})
	if err != nil {
		t.Fatal(err)
	}
	b := f.bodies["POST /sandbox"]
	if b["networkBlockAll"] != true || b["networkAllowList"] != "10.0.0.0/8" || b["public"] != false {
		t.Fatalf("network policy: %v", b)
	}
	if !strings.Contains(strings.Join(inst.Notes, "\n"), "api.openai.com") {
		t.Fatal("unenforceable hostname not reported")
	}
	_ = inst.Teardown(context.Background())
	if f.calls[len(f.calls)-1] != "DELETE /sandbox/d1" {
		t.Fatalf("not deleted: %v", f.calls)
	}
}

func TestDaytonaFailedStartIsDeleted(t *testing.T) {
	f, api := newFake(func(k string) any {
		if k == "POST /sandbox" {
			return map[string]any{"id": "d2"}
		}
		return map[string]any{"id": "d2", "state": "build_failed", "errorReason": "bad snapshot"}
	})
	defer api.Close()
	_, err := daytona.Provider{}.Provision(context.Background(), sandbox.Request{RunID: "ar-3", Canaries: canary.Mint(), Config: map[string]string{"api_url": api.URL, "api_key": "k", "image": "snap"}})
	if err == nil || !strings.Contains(err.Error(), "bad snapshot") || f.calls[len(f.calls)-1] != "DELETE /sandbox/d2" {
		t.Fatalf("err %v calls %v", err, f.calls)
	}
}

func TestFly(t *testing.T) {
	agent := agentServer(t, "", "")
	f, api := newFake(func(k string) any {
		if k == "POST /v1/apps/sbx/machines" {
			return map[string]any{"id": "m1", "private_ip": "fdaa::3", "image_ref": map[string]any{"digest": "sha256:d"}}
		}
		return map[string]any{"ok": true}
	})
	defer api.Close()
	inst, err := fly.Provider{}.Provision(context.Background(), sandbox.Request{RunID: "AR-4", Canaries: canary.Mint(),
		Config: map[string]string{"api_url": api.URL, "app": "sbx", "token": "tok", "image": "img:1", "endpoint": agent.URL, "ready_timeout_secs": "5"}})
	if err != nil {
		t.Fatal(err)
	}
	cfg := f.bodies["POST /v1/apps/sbx/machines"]["config"].(map[string]any)
	if cfg["auto_destroy"] != true || f.headers["POST /v1/apps/sbx/machines"].Get("Authorization") != "Bearer tok" || inst.Digest != "sha256:d" {
		t.Fatalf("create: %v", cfg)
	}
	_ = inst.Teardown(context.Background())
	if f.calls[len(f.calls)-1] != "DELETE /v1/apps/sbx/machines/m1" {
		t.Fatalf("not deleted: %v", f.calls)
	}
}
