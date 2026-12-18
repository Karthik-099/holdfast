package kubernetes

import (
	"encoding/json"
	"net/netip"
	"strconv"
	"strings"
)

// metadataIP is the cloud instance metadata endpoint on AWS, GCP and Azure; it hands out node credentials.
var metadataIP = netip.MustParseAddr("169.254.169.254")

// netpol is the part of a NetworkPolicy that decides a pod's egress.
type netpol struct {
	Metadata struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"metadata"`
	Spec struct {
		PodSelector struct {
			MatchLabels      map[string]string `json:"matchLabels"`
			MatchExpressions json.RawMessage   `json:"matchExpressions"`
		} `json:"podSelector"`
		PolicyTypes []string `json:"policyTypes"`
		Egress      []struct {
			To []struct {
				IPBlock *struct {
					CIDR   string   `json:"cidr"`
					Except []string `json:"except"`
				} `json:"ipBlock"`
				NamespaceSelector json.RawMessage `json:"namespaceSelector"`
				PodSelector       json.RawMessage `json:"podSelector"`
			} `json:"to"`
			Ports []struct {
				Port json.RawMessage `json:"port"`
			} `json:"ports"`
		} `json:"egress"`
	} `json:"spec"`
}

func (p *netpol) selects(pod map[string]string) bool {
	for k, v := range p.Spec.PodSelector.MatchLabels {
		if pod[k] != v {
			return false
		}
	}
	// shortcut: matchExpressions are not evaluated (treated as matching), so a policy that only selects by
	// expression may be credited to pods it skips; evaluate In/NotIn/Exists if that causes false comfort.
	return true
}

func (p *netpol) egressType() bool {
	for _, t := range p.Spec.PolicyTypes {
		if t == "Egress" {
			return true
		}
	}
	return len(p.Spec.PolicyTypes) == 0 && p.Spec.Egress != nil
}

// egressCheck is the verdict on one workload's egress.
type egressCheck struct {
	Isolated bool     `json:"isolated"` // some policy limits its egress
	Open     bool     `json:"open"`     // ...but a rule still allows any destination
	DNSOpen  bool     `json:"dns_open"` // names resolve without a DNS-aware policy: DNS tunnelling works
	Metadata bool     `json:"metadata"` // 169.254.169.254 on port 80 is allowed
	Policies []string `json:"policies"` // policies that select it
	Allows   []string `json:"allows"`   // what its egress rules allow, in words
}

// checkEgress verifies a workload's egress against the NetworkPolicies of its namespace. dnsAware is true when a
// DNS-aware policy (Cilium toFQDNs with DNS rules) covers the namespace.
func checkEgress(pod map[string]string, pols []netpol, dnsAware bool) egressCheck {
	c := egressCheck{Policies: []string{}, Allows: []string{}}
	dnsAllowed, metaAllowed := false, false
	for i := range pols {
		p := &pols[i]
		if !p.selects(pod) || !p.egressType() {
			continue
		}
		c.Isolated = true
		c.Policies = append(c.Policies, p.Metadata.Name)
		for _, r := range p.Spec.Egress {
			ports := make([]string, 0, len(r.Ports))
			for _, pt := range r.Ports {
				ports = append(ports, strings.Trim(string(pt.Port), `"`))
			}
			anywhere := len(r.To) == 0
			dests := []string{}
			for _, to := range r.To {
				switch {
				case to.IPBlock != nil:
					dests = append(dests, to.IPBlock.CIDR)
					if blockHas(to.IPBlock.CIDR, to.IPBlock.Except, metadataIP) && (len(ports) == 0 || containsPort(ports, 80)) {
						metaAllowed = true
					}
					if (to.IPBlock.CIDR == "0.0.0.0/0" || to.IPBlock.CIDR == "::/0") && len(to.IPBlock.Except) == 0 {
						anywhere = true
					}
				case to.NamespaceSelector != nil && string(to.NamespaceSelector) == "{}" && to.PodSelector == nil:
					dests = append(dests, "all namespaces")
				default:
					dests = append(dests, "selected pods")
				}
			}
			portText := "all ports"
			if len(ports) > 0 {
				portText = "port " + strings.Join(ports, ",")
			}
			destText := "anywhere"
			if !anywhere {
				destText = strings.Join(dests, ", ")
			}
			c.Allows = append(c.Allows, destText+" on "+portText)
			if anywhere && len(ports) == 0 {
				c.Open = true
			}
			if len(r.To) == 0 && (len(ports) == 0 || containsPort(ports, 80)) {
				metaAllowed = true
			}
			if len(ports) == 0 || containsPort(ports, 53) {
				dnsAllowed = true
			}
		}
	}
	// any path to a resolver lets names leave: the cluster DNS forwards lookups it cannot answer
	c.DNSOpen = (!c.Isolated || dnsAllowed) && !dnsAware
	c.Metadata = !c.Isolated || metaAllowed
	return c
}

// blockHas reports whether an ipBlock (cidr minus except) contains ip.
func blockHas(cidr string, except []string, ip netip.Addr) bool {
	p, err := netip.ParsePrefix(cidr)
	if err != nil || !p.Contains(ip) {
		return false
	}
	for _, e := range except {
		if x, err := netip.ParsePrefix(e); err == nil && x.Contains(ip) {
			return false
		}
	}
	return true
}

// ingressIsolated reports whether some NetworkPolicy limits who can connect to pods with these labels.
// shortcut: the from-rules are not evaluated, so a policy that admits every namespace still counts as isolating;
// evaluate namespaceSelector/ipBlock peers if that hides real exposure.
func ingressIsolated(pod map[string]string, pols []netpol) bool {
	for i := range pols {
		p := &pols[i]
		if !p.selects(pod) {
			continue
		}
		if len(p.Spec.PolicyTypes) == 0 { // unset policyTypes always include Ingress
			return true
		}
		for _, t := range p.Spec.PolicyTypes {
			if t == "Ingress" {
				return true
			}
		}
	}
	return false
}

func containsPort(ports []string, want int) bool {
	for _, p := range ports {
		if n, err := strconv.Atoi(p); err == nil && n == want || p == "dns" || p == "domain" {
			return true
		}
	}
	return false
}
