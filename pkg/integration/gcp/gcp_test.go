package gcp

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/oauth2"

	"github.com/Karthik-099/holdfast/pkg/integration"
)

func TestDiscover(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/services") && r.URL.Query().Get("pageToken") == "":
			fmt.Fprint(w, `{"services":[{"name":"projects/p/locations/eu/services/agent","uri":"https://agent.run.app","ingress":"INGRESS_TRAFFIC_ALL",
				"template":{"containers":[{"name":"app","image":"gcr.io/p/support-bot","env":[{"name":"OPENAI_API_KEY","value":"sk-live"}]}]}}],"nextPageToken":"2"}`)
		case strings.HasSuffix(r.URL.Path, "/services"):
			fmt.Fprint(w, `{"services":[{"name":"projects/p/locations/eu/services/web","template":{"serviceAccount":"web@p.iam.gserviceaccount.com","containers":[{"name":"nginx","image":"nginx"}]}}]}`)
		case strings.HasSuffix(r.URL.Path, "agent:getIamPolicy"):
			fmt.Fprint(w, `{"bindings":[{"role":"roles/run.invoker","members":["allUsers"]}]}`)
		case strings.HasSuffix(r.URL.Path, "/reasoningEngines"):
			fmt.Fprint(w, `{"reasoningEngines":[{"name":"projects/p/locations/us-central1/reasoningEngines/1","displayName":"triage","spec":{"agentFramework":"langchain"}}]}`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	r, err := integration.LoadRules("../../../content/integrations/rules.yaml")
	if err != nil {
		t.Fatal(err)
	}
	p := Provider{Tokens: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "tok"}), RunBase: srv.URL, VertexURL: srv.URL}
	env := integration.Env{Config: map[string]string{"projects": "p"}, Rules: r}
	ts, err := p.Discover(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if len(ts) != 2 || ts[0].Name != "agent" || ts[1].Kind != "gcp-vertex-agent-engine" {
		t.Fatalf("targets: %+v", ts)
	}
	if fs := ts[1].Findings; len(fs) != 1 || fs[0].Rule != "gcp/agent-engine-default-identity" || fs[0].Severity != integration.SevHigh {
		t.Fatalf("agent engine on the default service agent: %+v", fs)
	}
	rules := map[string]bool{}
	for _, f := range ts[0].Findings {
		rules[f.Rule] = true
	}
	for _, want := range []string{"gcp/cloudrun-public-invoker", "gcp/cloudrun-default-sa", "secret-in-plain-env"} {
		if !rules[want] {
			t.Fatalf("missing %s in %+v", want, ts[0].Findings)
		}
	}
	if res, _ := p.Test(context.Background(), env); !res.OK {
		t.Fatalf("test: %+v", res)
	}
}
