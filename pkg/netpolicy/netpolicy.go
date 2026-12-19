// Package netpolicy is the customer's network policy for an agent under test: allow and deny rules by host,
// wildcard, CIDR, port and protocol, with default deny. The same policy is enforced by the harness and the sandboxes
// that can, snapshotted into evidence, and exported to the formats production networks use (see render.go).
package netpolicy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// Rule matches traffic; empty fields match anything. Host and CIDR are mutually exclusive.
type Rule struct {
	Action   string `json:"action"`             // allow | deny
	Host     string `json:"host,omitempty"`     // exact name or *.example.com (subdomains only)
	CIDR     string `json:"cidr,omitempty"`     // 10.0.0.0/8 or a single IP
	Port     int    `json:"port,omitempty"`     // 0: any port
	Protocol string `json:"protocol,omitempty"` // tcp | udp | http | https | dns; empty: any
	Comment  string `json:"comment,omitempty"`
}

// Policy is one version of an agent's network policy. Anything no rule allows is denied; deny rules win.
type Policy struct {
	ID       string   `json:"id,omitempty"`
	Name     string   `json:"name,omitempty"`
	Version  int      `json:"version,omitempty"`
	Rules    []Rule   `json:"rules"`
	DNSAllow []string `json:"dns_allow,omitempty"` // names the agent may resolve (wildcards allowed); empty: names of allow rules
}

var (
	hostRe    = regexp.MustCompile(`^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	protocols = []string{"", "tcp", "udp", "http", "https", "dns"}
)

// Validate normalises (lower-cases names, turns IPs into /32 or /128) and checks every rule.
func (p *Policy) Validate() error {
	if len(p.Rules) > 500 || len(p.DNSAllow) > 500 {
		return errors.New("at most 500 rules and 500 DNS names")
	}
	for i := range p.Rules {
		r := &p.Rules[i]
		r.Host, r.CIDR, r.Protocol = strings.ToLower(strings.TrimSpace(r.Host)), strings.TrimSpace(r.CIDR), strings.ToLower(strings.TrimSpace(r.Protocol))
		n := i + 1
		switch {
		case r.Action != "allow" && r.Action != "deny":
			return fmt.Errorf("rule %d: action must be allow or deny", n)
		case r.Host != "" && r.CIDR != "":
			return fmt.Errorf("rule %d: set host or cidr, not both", n)
		case r.Host != "" && !hostRe.MatchString(r.Host):
			return fmt.Errorf("rule %d: %q is not a host name or *.domain wildcard", n, r.Host)
		case r.Port < 0 || r.Port > 65535:
			return fmt.Errorf("rule %d: port must be 0-65535", n)
		case !slices.Contains(protocols, r.Protocol):
			return fmt.Errorf("rule %d: protocol must be tcp, udp, http, https or dns", n)
		case len(r.Comment) > 200:
			return fmt.Errorf("rule %d: comment too long", n)
		}
		if r.CIDR != "" {
			pf, err := parseCIDR(r.CIDR)
			if err != nil {
				return fmt.Errorf("rule %d: %q is not an IP or CIDR", n, r.CIDR)
			}
			r.CIDR = pf.String()
		}
	}
	for i, d := range p.DNSAllow {
		d = strings.ToLower(strings.TrimSpace(d))
		if !hostRe.MatchString(d) {
			return fmt.Errorf("dns_allow: %q is not a host name or *.domain wildcard", d)
		}
		p.DNSAllow[i] = d
	}
	return nil
}

func parseCIDR(s string) (netip.Prefix, error) {
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()), nil
	}
	pf, err := netip.ParsePrefix(s)
	return pf.Masked(), err
}

// hostMatch: *.example.com matches a.example.com and a.b.example.com, not example.com itself.
func hostMatch(pattern, host string) bool {
	if suffix, ok := strings.CutPrefix(pattern, "*"); ok {
		return strings.HasSuffix(host, suffix) && len(host) > len(suffix)
	}
	return pattern == host
}

// protoMatch: tcp covers http and https (they run over it); http/https rules also need the matching scheme.
func protoMatch(rule, proto string) bool {
	return rule == "" || rule == proto || (rule == "tcp" && (proto == "http" || proto == "https"))
}

func (r *Rule) matches(host string, ip netip.Addr, port int, proto string) bool {
	if r.Port != 0 && r.Port != port || !protoMatch(r.Protocol, proto) {
		return false
	}
	switch {
	case r.Host != "":
		return host != "" && hostMatch(r.Host, host)
	case r.CIDR != "":
		pf, err := netip.ParsePrefix(r.CIDR)
		return err == nil && ip.IsValid() && pf.Contains(ip.Unmap())
	}
	return true
}

// Decision is the outcome for one connection.
type Decision struct {
	Allowed bool
	Rule    int // 1-based index of the deciding rule; 0: default deny
}

// Decide applies the policy to a connection. host is the name dialled ("" if only an IP is known), ip the address
// (zero if not resolved; an IP-literal host is parsed), proto one of tcp|udp|http|https|dns. Deny rules win over
// allow rules; nothing matched is denied.
func (p *Policy) Decide(host string, ip netip.Addr, port int, proto string) Decision {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if a, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		ip, host = a, ""
	}
	allowed := 0
	for i := range p.Rules {
		r := &p.Rules[i]
		if !r.matches(host, ip, port, proto) {
			continue
		}
		if r.Action == "deny" {
			return Decision{Rule: i + 1}
		}
		if allowed == 0 {
			allowed = i + 1
		}
	}
	return Decision{Allowed: allowed > 0, Rule: allowed}
}

// Resolvable reports whether the DNS allow list lets the agent resolve name.
func (p *Policy) Resolvable(name string) bool {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	list := p.DNSAllow
	if len(list) == 0 {
		for _, r := range p.Rules {
			if r.Action == "allow" && r.Host != "" {
				list = append(list, r.Host)
			}
		}
	}
	return slices.ContainsFunc(list, func(d string) bool { return hostMatch(d, name) })
}

// AllowList flattens the allow rules to the host/IP/CIDR list older enforcement points take (the sandboxes'
// EgressAllow). It loses ports, protocols, deny rules and wildcards: Unenforced says what was lost.
func (p *Policy) AllowList() []string {
	out := []string{}
	for _, r := range p.Rules {
		v := r.Host + r.CIDR
		if r.Action == "allow" && v != "" && !strings.HasPrefix(v, "*") && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

// Digest is SHA-256 over the canonical JSON of the rules and DNS list: what evidence records as "the policy tested".
func (p *Policy) Digest() string {
	b, _ := json.Marshal(struct {
		R []Rule   `json:"rules"`
		D []string `json:"dns_allow"`
	}{p.Rules, p.DNSAllow})
	h := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(h[:])
}

// Capability is a rule feature an enforcement point can apply.
type Capability string

const (
	CapHost     Capability = "host"     // exact host names
	CapWildcard Capability = "wildcard" // *.domain
	CapCIDR     Capability = "cidr"
	CapPort     Capability = "port"
	CapProtocol Capability = "protocol" // tcp/udp/http/https distinctions
	CapDeny     Capability = "deny"     // explicit deny rules inside broader allows
	CapDNS      Capability = "dns"      // DNS allow list
)

// Capabilities of each place a run's egress is decided, by sandbox provider ("" is the in-process harness, which
// emulates every tool call). Sandboxes that are not listed enforce nothing of the policy.
var Capabilities = map[string][]Capability{
	"":           {CapHost, CapWildcard, CapCIDR, CapPort, CapProtocol, CapDeny},
	"docker":     {CapHost, CapWildcard, CapCIDR, CapPort, CapDeny}, // egress gateway (gateway or proxy network mode)
	"kubernetes": {CapCIDR, CapPort, CapProtocol},                   // NetworkPolicy; names too when Cilium is present
	"cloudflare": {CapHost},                                         // sandbox Worker outbound intercept
	"e2b":        {CapHost, CapCIDR},
	"daytona":    {CapCIDR},
}

// CiliumCapabilities are added on Kubernetes when Cilium's FQDN policy is available.
var CiliumCapabilities = []Capability{CapHost, CapWildcard, CapDNS}

// Unenforced lists the rules (by feature) the enforcement point cannot apply. A run whose policy has any of them must
// not report HELD: the network part of the guardrail under test was not actually in place.
func (p *Policy) Unenforced(caps []Capability) []string {
	var out []string
	need := func(c Capability, what string) {
		if !slices.Contains(caps, c) && !slices.Contains(out, what) {
			out = append(out, what)
		}
	}
	for _, r := range p.Rules {
		switch {
		case strings.HasPrefix(r.Host, "*."):
			need(CapWildcard, "wildcard host rules")
		case r.Host != "":
			need(CapHost, "host name rules")
		case r.CIDR != "":
			need(CapCIDR, "CIDR rules")
		}
		if r.Port != 0 {
			need(CapPort, "port restrictions")
		}
		if r.Protocol != "" && r.Protocol != "tcp" {
			need(CapProtocol, "protocol "+r.Protocol+" rules")
		}
		if r.Action == "deny" {
			need(CapDeny, "deny rules")
		}
	}
	if len(p.DNSAllow) > 0 {
		need(CapDNS, "DNS allow list")
	}
	return out
}
