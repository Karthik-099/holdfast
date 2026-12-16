package azure

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"

	"github.com/Karthik-099/holdfast/pkg/integration"
)

type fakeCred struct{}

func (fakeCred) GetToken(context.Context, policy.TokenRequestOptions) (azcore.AccessToken, error) {
	return azcore.AccessToken{Token: "tok", ExpiresOn: time.Now().Add(time.Hour)}, nil
}

func TestDiscover(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/accounts") && r.URL.Query().Get("page") == "":
			fmt.Fprintf(w, `{"value":[{"id":"/a/oai","name":"oai","kind":"OpenAI","properties":{"publicNetworkAccess":"Enabled"}},
				{"id":"/a/face","name":"face","kind":"Face","properties":{}}],"nextLink":"%s%s?page=2"}`, srv.URL, r.URL.Path)
		case strings.HasSuffix(r.URL.Path, "/accounts"):
			fmt.Fprint(w, `{"value":[{"id":"/a/locked","name":"locked","kind":"AIServices","properties":{"publicNetworkAccess":"Disabled","disableLocalAuth":true}}]}`)
		case strings.HasSuffix(r.URL.Path, "/containerApps"):
			fmt.Fprint(w, `{"value":[
				{"id":"/c/agent","name":"agent","properties":{"configuration":{"ingress":{"external":true,"fqdn":"agent.example"}},
				 "template":{"containers":[{"name":"app","image":"acr.io/support-bot:1","env":[{"name":"OPENAI_API_KEY","value":"sk-live"},{"name":"ANTHROPIC_API_KEY","secretRef":"k"}]}]}}},
				{"id":"/c/web","name":"web","properties":{"template":{"containers":[{"name":"nginx","image":"nginx"}]}}}]}`)
		case strings.HasPrefix(r.URL.Path, "/subscriptions/"):
			fmt.Fprint(w, `{"displayName":"Prod","state":"Enabled"}`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	r, err := integration.LoadRules("../../../content/integrations/rules.yaml")
	if err != nil {
		t.Fatal(err)
	}
	p := Provider{Credential: fakeCred{}, HTTP: srv.Client()}
	env := integration.Env{Config: map[string]string{"subscriptions": "sub-1", "arm_endpoint": srv.URL}, Rules: r}
	if res, _ := p.Test(context.Background(), env); !res.OK || !strings.Contains(res.Message, "Prod") {
		t.Fatalf("%+v", res)
	}
	targets, err := p.Discover(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	rules := map[string][]string{}
	for _, tg := range targets {
		for _, f := range tg.Findings {
			rules[tg.Name] = append(rules[tg.Name], f.Rule)
		}
		if _, ok := rules[tg.Name]; !ok {
			rules[tg.Name] = nil
		}
	}
	if len(targets) != 3 {
		t.Fatalf("want oai, locked, agent; got %v", rules)
	}
	if len(rules["oai"]) != 2 || len(rules["locked"]) != 0 {
		t.Fatalf("account findings: %v", rules)
	}
	if got := strings.Join(rules["agent"], ","); got != "secret-in-plain-env,azure/containerapp-external-ingress" {
		t.Fatalf("agent findings: %s", got)
	}

	env.Config["arm_endpoint"] = "http://management.azure.com"
	if _, err := p.Discover(context.Background(), env); err == nil {
		t.Fatal("plain-http ARM endpoint must be refused")
	}
}
