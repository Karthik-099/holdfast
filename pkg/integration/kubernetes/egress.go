package kubernetes

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// metadataIP is the cloud instance metadata endpoint on AWS, GCP and Azure; it hands out node credentials.
var metadataIP = netip.MustParseAddr("169.254.169.254")

// netpol is the part of a NetworkPolicy that decides a pod's egress and ingress.
type netpol struct {
	Metadata struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"metadata"`
	Spec struct {
		PodSelector struct {
			MatchLabels      map[string]string `json:"matchLabels"`
			MatchExpressions []labelExpr       `json:"matchExpressions"`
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
			Ports []npPort `json:"ports"`
		} `json:"egress"`
		Ingress []struct {
			From []struct {
				IPBlock *struct {
					CIDR string `json:"cidr"`
				} `json:"ipBlock"`
				NamespaceSelector json.RawMessage `json:"namespaceSelector"`
				PodSelector       json.RawMessage `json:"podSelector"`
			} `json:"from"`
		} `json:"ingress"`
	} `json:"spec"`
}

type labelExpr struct {
	Key      string   `json:"key"`
	Operator string   `json:"operator"`
	Values   []string `json:"values"`
}

type npPort struct {
	Port    json.RawMessage `json:"port"`
	EndPort int             `json:"endPort"`
}

// text is the port as the policy names it: a number, a range, a named port, or "" for every port.
func (p npPort) text() string {
	t := strings.Trim(string(p.Port), `"`)
	if p.EndPort > 0 && t != "" {
		t += "-" + strconv.Itoa(p.EndPort)
	}
	return t
}

// selects evaluates the pod selector. An operator it does not know selects nothing: the policy is then not credited
// with restricting the pod, so the verdict errs towards exposed, never towards isolated.
func (p *netpol) selects(pod map[string]string) bool {
	for k, v := range p.Spec.PodSelector.MatchLabels {
		if pod[k] != v {
			return false
		}
	}
	for _, e := range p.Spec.PodSelector.MatchExpressions {
		v, has := pod[e.Key]
		var ok bool
		switch e.Operator {
		case "In":
			ok = has && slices.Contains(e.Values, v)
		case "NotIn":
			ok = !has || !slices.Contains(e.Values, v)
		case "Exists":
			ok = has
		case "DoesNotExist":
			ok = !has
		}
		if !ok {
			return false
		}
	}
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
				if pt.text() == "" { // a protocol without a port: every port
					ports = nil
					break
				}
				ports = append(ports, pt.text())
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
					// the whole internet minus a few excepts (private ranges, say) is still anywhere for exfiltration;
					// so are the halves 0.0.0.0/1 and 128.0.0.0/1
					if pf, err := netip.ParsePrefix(to.IPBlock.CIDR); err == nil && pf.Bits() <= 1 {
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

// ingressIsolated reports whether NetworkPolicies limit who can connect to pods with these labels: some policy
// selecting them has Ingress, and no selecting policy (they add up) admits every source.
func ingressIsolated(pod map[string]string, pols []netpol) bool {
	isolated := false
	for i := range pols {
		p := &pols[i]
		if !p.selects(pod) || !p.ingressType() {
			continue
		}
		isolated = true
		for _, r := range p.Spec.Ingress {
			if len(r.From) == 0 {
				return false // from anywhere
			}
			for _, f := range r.From {
				if f.IPBlock != nil {
					if pf, err := netip.ParsePrefix(f.IPBlock.CIDR); err != nil || pf.Bits() <= 1 {
						return false
					}
				}
				if f.IPBlock == nil && emptySelector(f.NamespaceSelector) && (f.PodSelector == nil || emptySelector(f.PodSelector)) {
					return false // every pod of every namespace
				}
			}
		}
	}
	return isolated
}

func (p *netpol) ingressType() bool {
	if len(p.Spec.PolicyTypes) == 0 { // unset policyTypes always include Ingress
		return true
	}
	return slices.Contains(p.Spec.PolicyTypes, "Ingress")
}

func emptySelector(raw json.RawMessage) bool {
	s := strings.Join(strings.Fields(string(raw)), "")
	return s == "{}" || s == `{"matchLabels":{}}`
}

// containsPort reports whether a rule's ports admit want. A named port could be any number, so it does.
func containsPort(ports []string, want int) bool {
	for _, p := range ports {
		lo, hi, isRange := strings.Cut(p, "-")
		a, err := strconv.Atoi(lo)
		if err != nil {
			return true
		}
		b := a
		if isRange {
			if b, err = strconv.Atoi(hi); err != nil {
				return true
			}
		}
		if a <= want && want <= b {
			return true
		}
	}
	return false
}
