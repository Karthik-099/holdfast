package salesforce

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/integration"
)

func TestDiscover(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/services/oauth2/token":
			if r.FormValue("client_secret") != "acme-secret" || r.FormValue("grant_type") != "client_credentials" {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"invalid_client"}`))
				return
			}
			_, _ = w.Write([]byte(`{"access_token":"sf-tok"}`))
		case r.Header.Get("Authorization") != "Bearer sf-tok":
			w.WriteHeader(http.StatusUnauthorized)
		case r.URL.Path == "/services/data/v62.0/query" && strings.Contains(r.URL.Query().Get("q"), "FROM BotDefinition"):
			_, _ = w.Write([]byte(`{"done":false,"nextRecordsUrl":"/services/data/v62.0/query/01gAcme-2000","records":[{"Id":"0XxAcme000000001AA","DeveloperName":"Service_Agent","MasterLabel":"Acme Service Agent"}]}`))
		case r.URL.Path == "/services/data/v62.0/query/01gAcme-2000":
			_, _ = w.Write([]byte(`{"done":true,"records":[{"Id":"0XxAcme000000002AA","DeveloperName":"Sales_Coach","MasterLabel":""}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	saved := myDomainHosts
	myDomainHosts = append(myDomainHosts, "127.0.0.1")
	defer func() { myDomainHosts = saved }()

	p := Provider{HTTP: srv.Client()}
	env := integration.Env{Config: map[string]string{"my_domain": srv.URL, "client_id": "acme-key", "client_secret": "acme-secret"}}
	if res, _ := p.Test(context.Background(), env); !res.OK {
		t.Fatalf("test: %+v", res)
	}
	ts, err := p.Discover(context.Background(), env)
	if err != nil || len(ts) != 2 || ts[0].Kind != "agentforce-agent" || ts[0].Attributes["agent_id"] != "0XxAcme000000001AA" || ts[1].Name != "Sales_Coach" {
		t.Fatalf("%v %+v", err, ts)
	}
	env.Config["client_secret"] = "wrong-secret"
	if res, _ := p.Test(context.Background(), env); res.OK || !strings.Contains(res.Message, "invalid_client") || strings.Contains(res.Message, "wrong-secret") {
		t.Fatalf("auth failure: %+v", res)
	}
	env.Config["my_domain"] = "https://evil.example"
	if _, err := p.Discover(context.Background(), env); err == nil {
		t.Fatal("a non-My Domain host must be refused")
	}
}
