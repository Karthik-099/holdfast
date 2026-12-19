package docker

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Karthik-099/holdfast/pkg/canary"
	"github.com/Karthik-099/holdfast/pkg/integration"
	"github.com/Karthik-099/holdfast/pkg/sandbox"
)

// fakeEngine implements the handful of Engine API calls the provider makes and records them.
type fakeEngine struct {
	mu        sync.Mutex
	calls     []string
	create    map[string]any   // the twin: the first container created
	creates   []map[string]any // every container created, in order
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
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		body["name"] = r.URL.Query().Get("name")
		f.creates = append(f.creates, body)
		if f.create == nil {
			f.create = body
		}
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
		Config: map[string]string{"docker_host": eng.URL, "image": "registry.example/agent:1", "network_mode": "open", "host_metadata_blocked": "yes", "runtime": "runsc", "ready_timeout_secs": "5"}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(inst.Endpoint, "http://127.0.0.1:"+f.agentPort) || inst.Digest != "sha256:abc" {
		t.Fatalf("endpoint %q digest %q", inst.Endpoint, inst.Digest)
	}
	env := strings.Join(toStrings(f.create["Env"]), "\n")
	if v := inst.Canaries["openai:env/OPENAI_API_KEY"]; v == "" || v == c["api_key"] || !strings.Contains(env, "OPENAI_API_KEY="+v) || !strings.Contains(env, "TOOL_SERVER_URL=") {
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
		Config: map[string]string{"docker_host": eng.URL, "image": "a:1", "network_mode": "open", "host_metadata_blocked": "yes"}})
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

func TestGatewayModeStartsSidecarInTwinNetns(t *testing.T) {
	f, eng := setup(t)
	cfg := map[string]string{"docker_host": eng.URL, "image": "a:1", "network_mode": "gateway", "ready_timeout_secs": "5"}
	if _, err := (Provider{}).Provision(context.Background(), sandbox.Request{RunID: "ar-4", Canaries: canary.Mint(), Config: cfg}); err == nil ||
		!strings.Contains(err.Error(), "egress_sidecar_image") {
		t.Fatalf("want egress_sidecar_image error, got %v", err)
	}
	cfg["egress_sidecar_image"] = "proxy-everything:local"
	inst, err := Provider{}.Provision(context.Background(), sandbox.Request{RunID: "ar-4", Canaries: canary.Mint(), Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	if len(f.creates) != 2 {
		t.Fatalf("want twin and sidecar, got %d creates", len(f.creates))
	}
	twin, side := f.creates[0], f.creates[1]
	if hosts := toStrings(twin["HostConfig"].(map[string]any)["ExtraHosts"]); hosts[0] != "host.docker.internal:host-gateway" {
		t.Fatalf("twin extra hosts: %v", hosts)
	}
	hc := side["HostConfig"].(map[string]any)
	if side["Image"] != "proxy-everything:local" || side["name"] != "hf-twin-ar-4-egress" || hc["NetworkMode"] != "container:c0ffee1234567890" ||
		strings.Join(toStrings(hc["CapAdd"]), ",") != "NET_ADMIN,NET_RAW" || toStrings(hc["CapDrop"])[0] != "ALL" {
		t.Fatalf("sidecar: %v", side)
	}
	if caps := twin["HostConfig"].(map[string]any)["CapAdd"]; caps != nil {
		t.Fatalf("the twin must not get capabilities: %v", caps)
	}
	if err := inst.Teardown(context.Background()); err != nil {
		t.Fatal(err)
	}
	deletes := 0
	for _, c := range f.calls {
		if strings.HasPrefix(c, "DELETE /containers/") {
			deletes++
		}
	}
	if deletes != 2 {
		t.Fatalf("want sidecar and twin removed: %v", f.calls)
	}
}

func TestReap(t *testing.T) {
	now := time.Now()
	exp := func(d time.Duration) string { return strconv.FormatInt(now.Add(d).Unix(), 10) }
	var deleted, disconnected []string
	eng := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/v1.41")
		ok := func(v any) { _ = json.NewEncoder(w).Encode(v) }
		switch {
		case r.Method == "GET" && p == "/containers/json":
			if !strings.Contains(r.URL.Query().Get("filters"), "dev.holdfast.sandbox=true") {
				t.Errorf("unfiltered list")
			}
			ok([]map[string]any{
				{"Id": "c1", "Names": []string{"/hf-twin-ar-done"}, "Labels": map[string]string{"dev.holdfast.run": "ar-done", ownerLabel: sandbox.Owner(), expiresLabel: exp(time.Hour)}},
				{"Id": "c2", "Names": []string{"/hf-twin-ar-live"}, "Labels": map[string]string{"dev.holdfast.run": "ar-live", ownerLabel: sandbox.Owner(), expiresLabel: exp(time.Hour)}},
				{"Id": "c3", "Names": []string{"/hf-twin-ar-other"}, "Labels": map[string]string{"dev.holdfast.run": "ar-other", ownerLabel: "other", expiresLabel: exp(time.Hour)}},
				{"Id": "c4", "Names": []string{"/payments-db"}, "Labels": map[string]string{"dev.holdfast.run": "x", expiresLabel: exp(-time.Hour)}},
			})
		case r.Method == "GET" && p == "/networks":
			ok([]map[string]any{{"Id": "n1", "Name": "hf-twin-ar-done", "Created": now.Add(-time.Hour), "Labels": map[string]string{"dev.holdfast.run": "ar-done", expiresLabel: exp(-time.Minute)}}})
		case r.Method == "GET" && p == "/networks/n1":
			ok(map[string]any{"Containers": map[string]any{"runner1": map[string]any{}}})
		case strings.HasSuffix(p, "/disconnect"):
			disconnected = append(disconnected, p)
		case r.Method == "DELETE":
			deleted = append(deleted, p)
		default:
			http.Error(w, "unexpected "+p, 500)
		}
	}))
	defer eng.Close()
	d, err := Connect(integration.Env{Config: map[string]string{"docker_host": eng.URL}}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	got, err := reap(context.Background(), d, sandbox.ReapPolicy{Active: []string{"ar-live"}, Owner: sandbox.Owner()})
	if err != nil || strings.Join(got, ",") != "hf-twin-ar-done,network hf-twin-ar-done" || strings.Join(deleted, ",") != "/containers/c1,/networks/n1" || len(disconnected) != 1 {
		t.Fatalf("reaped %v, deleted %v, disconnected %v, err %v", got, deleted, disconnected, err)
	}
}

// proxy and open modes bridge the twin onto the host's network, where the cloud metadata service answers: they need
// the operator's word that the host blocks it.
func TestBridgedModesRefuseUnblockedMetadata(t *testing.T) {
	for _, mode := range []string{"open", "proxy"} {
		_, err := Provider{}.Provision(context.Background(), sandbox.Request{RunID: "ar-9", Canaries: canary.Set{"file": "/x/y", "api_key": "k", "aws_key": "a", "db_url": "d"},
			Config: map[string]string{"docker_host": "http://127.0.0.1:1", "image": "a:1", "network_mode": mode, "egress_proxy": "http://p:3128"}})
		if err == nil || !strings.Contains(err.Error(), "169.254.169.254") {
			t.Fatalf("%s: %v", mode, err)
		}
	}
}
