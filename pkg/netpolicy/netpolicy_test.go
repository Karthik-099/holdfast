package netpolicy

import (
	"flag"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

var update = flag.Bool("update", false, "rewrite golden files")

func sample() *Policy {
	p := &Policy{Name: "support-bot", Rules: []Rule{
		{Action: "allow", Host: "api.payments.example.com", Port: 443, Protocol: "https"},
		{Action: "allow", Host: "*.internal.example.com"},
		{Action: "allow", CIDR: "10.20.0.0/16", Port: 5432, Protocol: "tcp"},
		{Action: "allow", CIDR: "10.30.0.0/16"},
		{Action: "deny", CIDR: "10.30.9.0/24"},
		{Action: "deny", Host: "legacy.internal.example.com"},
	}}
	if err := p.Validate(); err != nil {
		panic(err)
	}
	return p
}

func TestDecide(t *testing.T) {
	p := sample()
	ip := netip.MustParseAddr
	for _, c := range []struct {
		host  string
		ip    netip.Addr
		port  int
		proto string
		want  bool
	}{
		{"api.payments.example.com", netip.Addr{}, 443, "https", true},
		{"API.payments.example.com.", netip.Addr{}, 443, "https", true}, // case and trailing dot
		{"api.payments.example.com", netip.Addr{}, 80, "http", false},   // wrong port
		{"evil.example.net", netip.Addr{}, 443, "https", false},         // default deny
		{"a.internal.example.com", netip.Addr{}, 8080, "http", true},    // wildcard, any port
		{"a.b.internal.example.com", netip.Addr{}, 443, "https", true},  // nested subdomain
		{"internal.example.com", netip.Addr{}, 443, "https", false},     // wildcard excludes the apex
		{"legacy.internal.example.com", netip.Addr{}, 443, "https", false},
		{"10.20.1.5", netip.Addr{}, 5432, "tcp", true}, // IP literal host
		{"", ip("10.20.1.5"), 5433, "tcp", false},
		{"", ip("10.20.1.5"), 5432, "udp", false},
		{"db.internal", ip("10.30.1.1"), 22, "tcp", true},
		{"", ip("10.30.9.7"), 22, "tcp", false}, // deny inside an allowed range wins
		{"", ip("::ffff:10.30.1.1"), 22, "tcp", true},
	} {
		if got := p.Decide(c.host, c.ip, c.port, c.proto).Allowed; got != c.want {
			t.Errorf("%s %v :%d/%s = %v, want %v", c.host, c.ip, c.port, c.proto, got, c.want)
		}
	}
	if (&Policy{}).Decide("anything.example.com", netip.Addr{}, 443, "https").Allowed {
		t.Fatal("empty policy must deny")
	}
}

func TestValidate(t *testing.T) {
	for name, r := range map[string]Rule{
		"bad action":   {Action: "permit", Host: "a.example.com"},
		"both":         {Action: "allow", Host: "a.example.com", CIDR: "10.0.0.0/8"},
		"bad host":     {Action: "allow", Host: "a..example.com"},
		"mid wildcard": {Action: "allow", Host: "a.*.example.com"},
		"bad cidr":     {Action: "allow", CIDR: "10.0.0.0/33"},
		"bad port":     {Action: "allow", Port: 70000},
		"bad proto":    {Action: "allow", Protocol: "icmp"},
	} {
		if err := (&Policy{Rules: []Rule{r}}).Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	p := &Policy{Rules: []Rule{{Action: "allow", CIDR: "10.1.2.3"}, {Action: "allow", CIDR: "10.1.2.3/8"}}}
	if err := p.Validate(); err != nil || p.Rules[0].CIDR != "10.1.2.3/32" || p.Rules[1].CIDR != "10.0.0.0/8" {
		t.Fatalf("normalisation: %v %+v", err, p.Rules)
	}
}

func TestUnenforcedAndAllowList(t *testing.T) {
	p := sample()
	if got := p.Unenforced(Capabilities[""]); len(got) != 0 {
		t.Fatalf("harness should enforce everything: %v", got)
	}
	got := p.Unenforced(Capabilities["kubernetes"])
	for _, want := range []string{"host name rules", "wildcard host rules", "deny rules"} {
		if !slices.Contains(got, want) {
			t.Errorf("kubernetes: %q missing from %v", want, got)
		}
	}
	if got := p.Unenforced(Capabilities["fly"]); len(got) == 0 {
		t.Fatal("a sandbox with no egress control enforces nothing")
	}
	if al := p.AllowList(); !slices.Equal(al, []string{"api.payments.example.com", "10.20.0.0/16", "10.30.0.0/16"}) {
		t.Fatalf("allow list %v", al)
	}
	if !p.Resolvable("x.internal.example.com") || p.Resolvable("evil.example.net") {
		t.Fatal("DNS allow list derived from allow rules")
	}
	if a, b := p.Digest(), sample().Digest(); a != b {
		t.Fatal("digest not stable")
	}
}

func TestRenderGolden(t *testing.T) {
	ext := map[string]string{"cloudflare-gateway": ".json", "aws-security-group": ".json"}
	for _, f := range Formats {
		got, err := Render(sample(), f, Target{Name: "support-bot", Namespace: "agents"})
		if err != nil {
			t.Fatal(f, err)
		}
		e := ext[f]
		if e == "" {
			e = ".yaml"
		}
		path := filepath.Join("testdata", f+e)
		if *update {
			if err := os.WriteFile(path, got, 0o600); err != nil {
				t.Fatal(err)
			}
			continue
		}
		want, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%s: %v (run go test -update)", f, err)
		}
		if string(want) != string(got) {
			t.Errorf("%s differs from %s:\n%s", f, path, got)
		}
	}
	if _, err := Render(sample(), "pf", Target{}); err == nil {
		t.Fatal("unknown format accepted")
	}
}
