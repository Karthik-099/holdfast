package external

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/integration"
)

func TestDiscoverOnlyVerifiedDomains(t *testing.T) {
	ollama := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/tags" {
			_, _ = w.Write([]byte(`{"models":[{"name":"llama3"}]}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer ollama.Close()
	u, _ := url.Parse(ollama.URL)
	_, port, _ := net.SplitHostPort(u.Host)

	token := VerifyToken("integration-1")
	lookupTXT = func(_ context.Context, d string) ([]string, error) {
		if d == "owned.test" {
			return []string{"v=spf1 -all", token}, nil
		}
		return []string{VerifyToken("someone-else")}, nil
	}
	lookupHost = func(context.Context, string) ([]string, error) { return []string{"127.0.0.1"}, nil }

	env := integration.Env{Config: map[string]string{
		"domains": "owned.test\nvictim.test", "hosts": "ai.owned.test\nai.victim.test", "ct_logs": "false",
		"ports": port, "allow_private": "true", TokenKey: token,
	}}
	res, _ := Provider{}.Test(context.Background(), env)
	if res.OK || res.Details["verified"].([]string)[0] != "owned.test" {
		t.Fatalf("test result: %+v", res)
	}
	ts, err := Provider{}.Discover(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if len(ts) != 2 { // owned.test + ai.owned.test; nothing under victim.test
		t.Fatalf("targets: %+v", ts)
	}
	for _, tg := range ts {
		if tg.Ref != "owned.test" && tg.Ref != "ai.owned.test" {
			t.Fatalf("probed unverified host %s", tg.Ref)
		}
		if len(tg.Findings) == 0 || tg.Findings[0].Rule != "exposed-ollama/"+port {
			t.Fatalf("findings: %+v", tg.Findings)
		}
	}

	env.Config["allow_private"] = "false"
	if ts, _ := (Provider{}).Discover(context.Background(), env); len(ts) != 0 {
		t.Fatal("private address probed without allow_private")
	}
	delete(env.Config, TokenKey)
	if _, err := (Provider{}).Discover(context.Background(), env); err == nil {
		t.Fatal("discovery ran without a verification token")
	}
}
