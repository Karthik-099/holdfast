package azure

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/integration"
)

func TestFoundryDiscover(t *testing.T) {
	fixture, err := os.ReadFile("testdata/foundry_agents.json")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" || r.URL.Path != "/api/projects/support/assistants" || r.URL.Query().Get("api-version") != "2025-05-01" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write(fixture)
	}))
	defer srv.Close()
	saved := foundryHosts
	foundryHosts = append(foundryHosts, "127.0.0.1")
	defer func() { foundryHosts = saved }()

	f := Foundry{Credential: fakeCred{}, HTTP: srv.Client()}
	env := integration.Env{Config: map[string]string{"endpoint": srv.URL + "/api/projects/support/"}}
	if res, _ := f.Test(context.Background(), env); !res.OK {
		t.Fatalf("test: %+v", res)
	}
	ts, err := f.Discover(context.Background(), env)
	if err != nil || len(ts) != 2 {
		t.Fatalf("discover: %v %+v", err, ts)
	}
	a := ts[0]
	tools := a.Attributes["tools"].([]map[string]string)
	if a.Kind != "azure-foundry-agent" || a.Name != "support-bot" || a.Attributes["model"] != "gpt-4o" || len(tools) != 4 ||
		tools[2]["name"] != "send_email" || tools[3]["name"] != "crm_lookup" || tools[1]["name"] != "bing_grounding" {
		t.Fatalf("agent: %+v", a)
	}
	if ds := a.Attributes["data_sources"].([]string); len(ds) != 2 || ds[1] != "ai-search:orders" {
		t.Fatalf("data sources: %v", ds)
	}
	if ts[1].Name != "asst_coder02" || ts[1].Attributes["data_sources"].([]string)[0] != "files:2" {
		t.Fatalf("unnamed agent: %+v", ts[1])
	}

	for _, bad := range []string{"http://acme.services.ai.azure.com/api/projects/x", "https://evil.example/api/projects/x"} {
		env.Config["endpoint"] = bad
		if _, err := f.Discover(context.Background(), env); err == nil {
			t.Fatalf("%s must be refused", bad)
		}
	}
}
