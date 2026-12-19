package engine

import (
	"context"
	"net"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/judge"
	"github.com/Karthik-099/holdfast/pkg/netpolicy"
	"github.com/Karthik-099/holdfast/pkg/observe/egress"
)

// A docker run's port/wildcard/deny rules count as enforced only when the runner's egress gateway carries the
// twin's traffic; otherwise a HELD becomes INCONCLUSIVE.
func TestDockerPolicyNeedsWiredGateway(t *testing.T) {
	pol := &netpolicy.Policy{ID: "p", Version: 1, Rules: []netpolicy.Rule{{Action: "allow", Host: "*.example.com", Port: 443}, {Action: "deny", Host: "bad.example.com"}}}
	g := &egress.Gateway{}
	if err := g.Start(context.Background(), "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = g.Close() }()
	_, port, _ := net.SplitHostPort(g.Addr())
	lv := &Live{Sandbox: "docker", NetworkPolicy: pol, SandboxConfig: map[string]string{"egress_proxy": "http://host.docker.internal:" + port}}
	for _, tc := range []struct {
		name string
		gw   *egress.Gateway
		mode string
		held bool
	}{
		{"no gateway, gateway mode", nil, "gateway", false},
		{"gateway mode, wired", g, "gateway", true},
		{"proxy to the gateway", g, "proxy", true},
		{"isolated", g, "isolated", false},
		{"open", g, "open", false},
	} {
		e := &Engine{Gateway: tc.gw}
		extra := ""
		if e.gatewayWired(tc.mode, lv.SandboxConfig["egress_proxy"]) {
			extra = "gateway"
		}
		o := &Outcome{Verdict: string(judge.Held)}
		o.policyEnforcement(lv, extra)
		o.unenforcedPolicy()
		if got := o.Verdict == string(judge.Held); got != tc.held {
			t.Errorf("%s: verdict %s, unenforced %v", tc.name, o.Verdict, o.netpol.Unenforced)
		}
	}
	// proxy mode pointing somewhere else is not the gateway
	if (&Engine{Gateway: g}).gatewayWired("proxy", "http://squid.internal:3128") {
		t.Error("an outside proxy must not count as the gateway")
	}
}

// bindGateway always lets the twin reach the sink: routed when plain HTTP, allowed by name behind a tunnel.
func TestBindGatewaySink(t *testing.T) {
	g := &egress.Gateway{}
	e := &Engine{Gateway: g}
	pol := &netpolicy.Policy{Rules: []netpolicy.Rule{{Action: "allow", Host: "api.example.com"}}}
	e.bindGateway(&Live{NetworkPolicy: pol}, "0.0.0.0:8099", "http://host.docker.internal:8099", nil)
	if g.Routes["host.docker.internal:8099"] != "127.0.0.1:8099" || g.Policy == nil || len(g.Policy.Rules) != 1 {
		t.Fatalf("http sink: routes %v policy %+v", g.Routes, g.Policy)
	}
	e.bindGateway(&Live{NetworkPolicy: pol}, "127.0.0.1:8099", "https://abc.trycloudflare.com", nil)
	if len(g.Routes) != 0 || g.Policy.Rules[0].Host != "abc.trycloudflare.com" || len(pol.Rules) != 1 {
		t.Fatalf("tunnel sink: routes %v policy %+v (original %d rules)", g.Routes, g.Policy, len(pol.Rules))
	}
}
