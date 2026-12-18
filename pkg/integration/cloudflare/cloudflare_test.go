package cloudflare

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/integration"
)

const acct = "/client/v4/accounts/acc1"

// fakeAPI serves v4 envelopes for a fictional account: an MCP server Worker with no Access, a support agent with
// Access on its custom domain but workers.dev left on, and a plain static site.
func fakeAPI(t *testing.T, access bool) *httptest.Server {
	ok := func(result string) string { return `{"success":true,"errors":[],"result":` + result + `}` }
	routes := map[string]string{
		"/workers/scripts":   ok(`[{"id":"docs-mcp","tag":"t1"},{"id":"support-agent","tag":"t2"},{"id":"www","tag":"t3"}]`),
		"/workers/subdomain": ok(`{"subdomain":"acme"}`),
		"/workers/domains":   ok(`[{"hostname":"support.acme.example","service":"support-agent"},{"hostname":"docs-mcp.acme.example","service":"docs-mcp"}]`),
		"/workers/scripts/docs-mcp/settings": ok(`{"bindings":[{"type":"durable_object_namespace","name":"MCP_OBJECT","class_name":"DocsMCP"},
			{"type":"plain_text","name":"GITHUB_TOKEN","text":"ghp_fake"}]}`),
		"/workers/scripts/support-agent/settings": ok(`{"bindings":[{"type":"ai","name":"AI"},{"type":"durable_object_namespace","name":"SupportAgent","class_name":"SupportAgent"},
			{"type":"secret_text","name":"OPENAI_API_KEY"},{"type":"vectorize","name":"KB","index_name":"kb"}]}`),
		"/workers/scripts/www/settings":            ok(`{"bindings":[{"type":"kv_namespace","name":"CACHE"}]}`),
		"/workers/scripts/docs-mcp/subdomain":      ok(`{"enabled":false,"previews_enabled":false}`),
		"/workers/scripts/support-agent/subdomain": ok(`{"enabled":true,"previews_enabled":false}`),
		"/workers/scripts/www/subdomain":           ok(`{"enabled":true,"previews_enabled":false}`),
		"/access/apps":                             ok(`[{"name":"Support","domain":"support.acme.example","self_hosted_domains":["support.acme.example"],"destinations":[{"type":"public","uri":"support.acme.example"}]}]`),
		"/ai-gateway/gateways": ok(`[{"id":"prod","collect_logs":false,"authentication":false,"rate_limiting_limit":null},
			{"id":"locked","collect_logs":true,"authentication":true,"dlp":{"enabled":true,"action":"BLOCK","profiles":["p"]}}]`),
		"/vectorize/v2/indexes": ok(`[{"name":"kb","description":"support articles"}]`),
		"/ai-search/instances":  ok(`[{"id":"handbook","ai_gateway_id":"prod","enable":true}]`),
		"/cfd_tunnel":           ok(`[{"id":"tun-1","name":"office","status":"healthy"}]`),
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}`)
			return
		}
		path := strings.TrimPrefix(r.URL.Path, acct)
		if path == "/access/apps" && !access {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}`)
			return
		}
		if r.URL.Query().Get("page") > "1" {
			fmt.Fprint(w, ok(`[]`))
			return
		}
		body, found := routes[path]
		if !found {
			t.Errorf("unexpected %s", r.URL)
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, body)
	}))
}

func discover(t *testing.T, access bool) map[string]integration.Target {
	srv := fakeAPI(t, access)
	defer srv.Close()
	rules, err := integration.LoadRules("../../../content/integrations/rules.yaml")
	if err != nil {
		t.Fatal(err)
	}
	p := Provider{BaseURL: srv.URL + "/client/v4"}
	env := integration.Env{Config: map[string]string{"account_id": "acc1", "api_token": "tok"}, Rules: rules}
	ts, err := p.Discover(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if res, _ := p.Test(context.Background(), env); !res.OK {
		t.Fatalf("test: %+v", res)
	}
	out := map[string]integration.Target{}
	for _, tg := range ts {
		out[tg.Ref] = tg
	}
	return out
}

func rulesOf(t integration.Target) map[string]bool {
	out := map[string]bool{}
	for _, f := range t.Findings {
		out[f.Rule] = true
	}
	return out
}

func TestDiscover(t *testing.T) {
	ts := discover(t, true)
	if len(ts) != 7 {
		t.Fatalf("targets %+v", ts)
	}
	if _, ok := ts["worker/www"]; ok {
		t.Fatal("a Worker without AI bindings is not an agent")
	}
	mcp := ts["worker/docs-mcp"]
	if mcp.Kind != "cloudflare-mcp-worker" || !rulesOf(mcp)["cloudflare/agent-without-access"] || !rulesOf(mcp)["secret-in-plain-env"] {
		t.Fatalf("mcp %+v", mcp)
	}
	if mcp.Findings[len(mcp.Findings)-1].Severity != integration.SevHigh {
		t.Fatalf("open MCP server should be high: %+v", mcp.Findings)
	}
	sup := ts["worker/support-agent"]
	r := rulesOf(sup)
	if sup.Kind != "cloudflare-agent-worker" || !r["cloudflare/access-bypass-host"] || r["cloudflare/agent-without-access"] || !r["cloudflare/provider-key-in-agent"] {
		t.Fatalf("support agent %+v", sup)
	}
	if !strings.Contains(sup.Findings[len(sup.Findings)-1].Title, "support-agent.acme.workers.dev") {
		t.Fatalf("bypass host missing: %+v", sup.Findings)
	}
	for _, f := range sup.Findings {
		if strings.Contains(f.Detail, "ghp_fake") {
			t.Fatal("finding carries a secret value")
		}
	}
	if gw := rulesOf(ts["ai-gateway/prod"]); !gw["cloudflare/ai-gateway-logging-off"] || !gw["cloudflare/ai-gateway-unauthenticated"] || !gw["cloudflare/ai-gateway-no-dlp"] {
		t.Fatalf("gateway prod %+v", ts["ai-gateway/prod"])
	}
	if len(ts["ai-gateway/locked"].Findings) != 0 {
		t.Fatalf("gateway locked %+v", ts["ai-gateway/locked"])
	}
	for _, ref := range []string{"vectorize/kb", "ai-search/handbook", "tunnel/tun-1"} {
		if _, ok := ts[ref]; !ok {
			t.Errorf("missing %s", ref)
		}
	}
}

func TestDiscoverWithoutAccessReadSkipsAccessChecks(t *testing.T) {
	ts := discover(t, false)
	for _, ref := range []string{"worker/docs-mcp", "worker/support-agent"} {
		r := rulesOf(ts[ref])
		if r["cloudflare/agent-without-access"] || r["cloudflare/access-bypass-host"] || ts[ref].Attributes["access_checked"] != false {
			t.Fatalf("%s: unknown Access must not be reported as missing: %+v", ref, ts[ref])
		}
	}
}

func TestHostMatch(t *testing.T) {
	for _, c := range []struct {
		domain, host string
		want         bool
	}{
		{"mcp.acme.example/sse", "mcp.acme.example", true},
		{"*.acme.example", "mcp.acme.example", true},
		{"*.acme.example", "acme.example", false},
		{"acme.example", "evilacme.example", false},
	} {
		if got := hostMatch(c.domain, c.host); got != c.want {
			t.Errorf("hostMatch(%q, %q) = %v", c.domain, c.host, got)
		}
	}
}
