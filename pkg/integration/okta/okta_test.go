package okta

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/blast"
	"github.com/Karthik-099/holdfast/pkg/integration"
)

func TestDiscover(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "SSWS okta-token-example" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"errorSummary":"Invalid token provided"}`))
			return
		}
		file := ""
		switch p := r.URL.Path; {
		case p == "/api/v1/apps" && r.URL.Query().Get("after") == "":
			if r.URL.Query().Get("limit") != "1" {
				w.Header().Set("Link", `<`+srv.URL+`/api/v1/apps?after=0oa2saml&limit=200>; rel="next"`)
			}
			file = "apps.json"
		case p == "/api/v1/apps":
			file = "apps_page2.json"
		case strings.HasSuffix(p, "/groups"):
			file = "groups_" + strings.Split(p, "/")[4] + ".json"
		case strings.HasSuffix(p, "/grants"):
			file = "grants_" + strings.Split(p, "/")[4] + ".json"
		}
		b, err := os.ReadFile("testdata/" + file)
		if err != nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write(b)
	}))
	defer srv.Close()
	saved := oktaHosts
	oktaHosts = append(oktaHosts, "127.0.0.1")
	defer func() { oktaHosts = saved }()

	p := Provider{HTTP: srv.Client()}
	env := integration.Env{Config: map[string]string{"org_url": srv.URL, "api_token": "okta-token-example"}}
	if res, _ := p.Test(context.Background(), env); !res.OK {
		t.Fatalf("test: %+v", res)
	}
	ts, err := p.Discover(context.Background(), env)
	if err != nil || len(ts) != 2 {
		t.Fatalf("want the two OIDC apps across both pages: %v %+v", err, ts)
	}
	agent := ts[0]
	gs := blast.Attr(agent.Attributes)
	if agent.Kind != "okta-oauth-app" || len(gs) != 3 || gs[0].Identity != "okta:0oa1agentclient" || gs[0].Actions[0] != "okta.groups.manage" || gs[0].Risk != "critical" {
		t.Fatalf("grants (revoked scope dropped, escalation first): %+v", gs)
	}
	if len(agent.Findings) != 1 || agent.Findings[0].Rule != "okta/app-admin-scope" {
		t.Fatalf("findings: %+v", agent.Findings)
	}
	if web := blast.Attr(ts[1].Attributes); len(web) != 1 || web[0].Resource != "okta-group:Everyone" || web[0].Risk != "medium" {
		t.Fatalf("Everyone assignment: %+v", web)
	}

	env.Config["api_token"] = "wrong"
	if res, _ := p.Test(context.Background(), env); res.OK || !strings.Contains(res.Message, "Invalid token") {
		t.Fatalf("bad token: %+v", res)
	}
	env.Config["org_url"] = "https://acme.okta.com.evil.example"
	if _, err := p.Discover(context.Background(), env); err == nil {
		t.Fatal("a non-Okta host must be refused")
	}
}
