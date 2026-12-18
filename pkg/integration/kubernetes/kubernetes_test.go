package kubernetes

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/blast"
	"github.com/Karthik-099/holdfast/pkg/integration"
)

func rules(t *testing.T) *integration.Rules {
	r, err := integration.LoadRules("../../../content/integrations/rules.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return r
}

const deployments = `{"items":[
 {"metadata":{"name":"support-agent","namespace":"ai","labels":{"app":"support"}},
  "spec":{"template":{"spec":{"containers":[
    {"name":"agent","image":"registry/support-agent:1.4","env":[
      {"name":"ANTHROPIC_API_KEY","valueFrom":{"secretKeyRef":{"name":"llm","key":"k"}}},
      {"name":"STRIPE_API_KEY","value":"sk_live_plaintext"}]},
    {"name":"tools","image":"ghcr.io/acme/postgres-mcp:0.3","securityContext":{"privileged":true}}]}}}},
 {"metadata":{"name":"billing","namespace":"ai"},
  "spec":{"template":{"spec":{"securityContext":{"runAsNonRoot":true},"automountServiceAccountToken":false,"containers":[{"name":"api","image":"registry/billing:2"}]}}}}]}`

func TestDiscoverClassifiesAgentsAndRisks(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/version":
			io.WriteString(w, `{"gitVersion":"v1.33.2"}`)
		case "/apis/apps/v1/namespaces/ai/deployments", "/apis/apps/v1/deployments":
			io.WriteString(w, deployments)
		case "/apis/apps/v1/namespaces/ai/statefulsets":
			io.WriteString(w, `{"items":[]}`)
		case "/apis/networking.k8s.io/v1/namespaces/ai/networkpolicies":
			io.WriteString(w, `{"items":[]}`)
		case "/apis/rbac.authorization.k8s.io/v1/rolebindings":
			io.WriteString(w, `{"items":[{"metadata":{"name":"agent-secrets","namespace":"ai"},"roleRef":{"kind":"Role","name":"secret-reader"},"subjects":[{"kind":"ServiceAccount","name":"default","namespace":"ai"}]}]}`)
		case "/apis/rbac.authorization.k8s.io/v1/roles":
			io.WriteString(w, `{"items":[{"metadata":{"name":"secret-reader","namespace":"ai"},"rules":[{"verbs":["get","list"],"resources":["secrets"]}]}]}`)
		case "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", "/apis/rbac.authorization.k8s.io/v1/clusterroles":
			io.WriteString(w, `{"items":[]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	env := integration.Env{Config: map[string]string{"api_server": srv.URL, "token": "tok", "namespaces": "ai"}, Rules: rules(t)}
	p := Provider{}
	spec := p.Spec()
	if err := spec.Validate(env.Config); err != nil {
		t.Fatal(err)
	}
	if res, _ := p.Test(context.Background(), env); !res.OK || !strings.Contains(res.Message, "v1.33.2") {
		t.Fatalf("test: %+v", res)
	}
	targets, err := p.Discover(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 1 {
		t.Fatalf("only the agent should be found (billing has no signals), got %d", len(targets))
	}
	tg := targets[0]
	if tg.Ref != "deployment/ai/support-agent" || !slices.Contains(tg.Signals, "llm-credential:ANTHROPIC_API_KEY") || !slices.Contains(tg.Signals, "image:ghcr.io/acme/postgres-mcp:0.3") {
		t.Fatalf("signals: %+v", tg)
	}
	if gs := blast.Attr(tg.Attributes); len(gs) != 1 || gs[0].Risk != "high" || gs[0].Identity != "k8s:ai/default" {
		t.Fatalf("blast-radius permissions: %+v", tg.Attributes["permissions"])
	}
	rulesFired := map[string]bool{}
	for _, f := range tg.Findings {
		rulesFired[f.Rule] = true
	}
	for _, want := range []string{"secret-in-plain-env", "k8s/privileged", "k8s/no-network-policy", "k8s/sa-token-mounted", "k8s/may-run-as-root"} { // gitleaks:allow (rule ids, not secrets)
		if !rulesFired[want] {
			t.Errorf("missing finding %s in %+v", want, tg.Findings)
		}
	}
	for _, f := range tg.Findings {
		if strings.Contains(f.Detail, "sk_live_plaintext") {
			t.Fatal("finding leaked the secret value")
		}
	}
}

func TestNotInClusterWithoutConfig(t *testing.T) {
	t.Setenv(envHost, "")
	res, _ := Provider{}.Test(context.Background(), integration.Env{Config: map[string]string{}, Rules: rules(t)})
	if res.OK || !strings.Contains(res.Message, "not running in a cluster") {
		t.Fatalf("%+v", res)
	}
}
