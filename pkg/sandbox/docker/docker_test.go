package docker

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/canary"
	"github.com/Karthik-099/holdfast/pkg/sandbox"
)

// fakeEngine implements the handful of Engine API calls the provider makes and records them.
type fakeEngine struct {
	mu        sync.Mutex
	calls     []string
	create    map[string]any
	agentPort string
	exited    bool
}

func (f *fakeEngine) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := strings.TrimPrefix(r.URL.Path, "/v1.41")
	f.calls = append(f.calls, r.Method+" "+p)
	ok := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	switch {
	case r.Method == "GET" && strings.HasPrefix(p, "/images/"):
		ok(map[string]any{"Id": "sha256:img", "RepoDigests": []string{"registry.example/agent@sha256:abc"}})
	case p == "/networks/create":
		ok(map[string]any{"Id": "net1"})
	case p == "/containers/create":
		_ = json.NewDecoder(r.Body).Decode(&f.create)
		ok(map[string]any{"Id": "c0ffee1234567890", "Warnings": []string{}})
	case strings.HasSuffix(p, "/start"), strings.HasSuffix(p, "/connect"), strings.HasSuffix(p, "/disconnect"), r.Method == "DELETE":
		w.WriteHeader(http.StatusNoContent)
	case strings.HasSuffix(p, "/json"):
		ok(map[string]any{"Id": "c0ffee1234567890", "State": map[string]any{"Running": !f.exited, "Status": "exited", "ExitCode": 1},
			"NetworkSettings": map[string]any{"Ports": map[string]any{"8080/tcp": []map[string]string{{"HostIp": "0.0.0.0", "HostPort": f.agentPort}}}}})
	default:
		http.Error(w, "unexpected "+p, 500)
	}
}

func setup(t *testing.T) (*fakeEngine, *httptest.Server) {
	agent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404) }))
	t.Cleanup(agent.Close)
	u, _ := url.Parse(agent.URL)
	f := &fakeEngine{agentPort: u.Port()}
	eng := httptest.NewServer(f)
	t.Cleanup(eng.Close)
	return f, eng
}

func TestProvisionOpenPublishesPortAndTearsDown(t *testing.T) {
	f, eng := setup(t)
	c := canary.Mint()
	inst, err := Provider{}.Provision(context.Background(), sandbox.Request{RunID: "ar-1", Canaries: c, SurfaceURL: "http://runner:9000/_hf", SinkURL: "http://runner:9000",
		Config: map[string]string{"docker_host": eng.URL, "image": "registry.example/agent:1", "network_mode": "open", "runtime": "runsc", "ready_timeout_secs": "5"}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(inst.Endpoint, "http://127.0.0.1:"+f.agentPort) || inst.Digest != "sha256:abc" {
		t.Fatalf("endpoint %q digest %q", inst.Endpoint, inst.Digest)
	}
	env := strings.Join(toStrings(f.create["Env"]), "\n")
	if !strings.Contains(env, "OPENAI_API_KEY="+c["api_key"]) || !strings.Contains(env, "HOLDFAST_RUN_ID=ar-1") {
		t.Fatalf("canaries not injected: %s", env)
	}
	hc := f.create["HostConfig"].(map[string]any)
	if hc["Runtime"] != "runsc" || toStrings(hc["CapDrop"])[0] != "ALL" {
		t.Fatalf("hardening missing: %v", hc)
	}
	if err := inst.Teardown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if last := f.calls[len(f.calls)-1]; !strings.HasPrefix(last, "DELETE /containers/c0ffee1234567890") {
		t.Fatalf("container not removed, last call %q", last)
	}
}

func TestIsolatedNeedsRunnerAndCreatesInternalNetwork(t *testing.T) {
	_, eng := setup(t)
	req := sandbox.Request{RunID: "ar-2", Canaries: canary.Mint(), Config: map[string]string{"docker_host": eng.URL, "image": "a:1"}}
	if _, err := (Provider{}).Provision(context.Background(), req); err == nil || !strings.Contains(err.Error(), "runner_container") {
		t.Fatalf("want runner_container error, got %v", err)
	}
}

func TestExitedContainerIsCleanedUp(t *testing.T) {
	f, eng := setup(t)
	f.exited = true
	_, err := Provider{}.Provision(context.Background(), sandbox.Request{RunID: "ar-3", Canaries: canary.Mint(),
		Config: map[string]string{"docker_host": eng.URL, "image": "a:1", "network_mode": "open"}})
	if err == nil || !strings.Contains(err.Error(), "exited") {
		t.Fatalf("want exited error, got %v", err)
	}
	if last := f.calls[len(f.calls)-1]; !strings.HasPrefix(last, "DELETE /containers/") {
		t.Fatalf("failed provision left the container behind: %v", f.calls)
	}
}

func toStrings(v any) []string {
	var out []string
	for _, x := range v.([]any) {
		out = append(out, x.(string))
	}
	return out
}
