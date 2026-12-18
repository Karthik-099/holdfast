package docker

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/integration"
)

func TestDiscoverFlagsRiskyAgentContainersOnly(t *testing.T) {
	eng := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/v1.41")
		enc := json.NewEncoder(w)
		switch p {
		case "/info":
			_ = enc.Encode(map[string]any{"Name": "vm-1", "ServerVersion": "27.0", "Containers": 3})
		case "/containers/json":
			_ = enc.Encode([]map[string]any{{"Id": "a"}, {"Id": "b"}, {"Id": "c", "Labels": map[string]string{"dev.holdfast.sandbox": "true"}}})
		case "/containers/a/json":
			_ = enc.Encode(map[string]any{"Name": "/support-agent", "State": map[string]any{"Running": true},
				"Config":     map[string]any{"Image": "acme/support-agent:1", "Env": []string{"OPENAI_API_KEY=sk-live-123", "PATH=/bin"}, "User": ""},
				"HostConfig": map[string]any{"Privileged": true, "Binds": []string{"/var/run/docker.sock:/var/run/docker.sock"}, "NetworkMode": "host"}})
		case "/containers/b/json":
			_ = enc.Encode(map[string]any{"Name": "/nginx", "Config": map[string]any{"Image": "nginx", "Env": []string{"PATH=/bin"}}, "HostConfig": map[string]any{}})
		default:
			http.Error(w, p, 404)
		}
	}))
	defer eng.Close()
	rules := &integration.Rules{LLMEnv: []string{"*OPENAI*"}, SecretEnv: []string{"*_KEY"}}
	env := integration.Env{Config: map[string]string{"docker_host": eng.URL}, Rules: rules}
	if res, _ := (Provider{}).Test(context.Background(), env); !res.OK {
		t.Fatalf("test failed: %s", res.Message)
	}
	got, err := Provider{}.Discover(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Name != "vm-1/support-agent" {
		t.Fatalf("want only the agent container, got %+v", got)
	}
	rulesHit := map[string]bool{}
	for _, f := range got[0].Findings {
		rulesHit[f.Rule] = true
	}
	for _, want := range []string{"docker/privileged", "docker/socket-mounted", "docker/host-network", "docker/runs-as-root", "secret-in-plain-env"} {
		if !rulesHit[want] {
			t.Errorf("missing finding %s", want)
		}
	}
	b, _ := json.Marshal(got)
	if strings.Contains(string(b), "sk-live-123") {
		t.Fatal("secret value leaked into the inventory")
	}
}
