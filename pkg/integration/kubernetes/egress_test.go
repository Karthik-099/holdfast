package kubernetes

import (
	"encoding/json"
	"testing"
)

func pols(t *testing.T, js string) []netpol {
	var ps []netpol
	if err := json.Unmarshal([]byte(js), &ps); err != nil {
		t.Fatal(err)
	}
	return ps
}

func TestCheckEgress(t *testing.T) {
	agent := map[string]string{"app": "support"}
	// default deny for the agent, DNS to kube-dns only, HTTPS to one CIDR
	strict := pols(t, `[{"metadata":{"name":"support-egress"},"spec":{"podSelector":{"matchLabels":{"app":"support"}},"policyTypes":["Egress"],
	  "egress":[{"to":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"kube-system"}},"podSelector":{"matchLabels":{"k8s-app":"kube-dns"}}}],"ports":[{"port":53,"protocol":"UDP"}]},
	            {"to":[{"ipBlock":{"cidr":"162.159.140.0/24"}}],"ports":[{"port":443}]}]}}]`)
	c := checkEgress(agent, strict, false)
	if !c.Isolated || c.Open || !c.DNSOpen || len(c.Allows) != 2 {
		t.Fatalf("strict policy: %+v", c)
	}
	if c := checkEgress(agent, strict, true); c.DNSOpen {
		t.Fatal("a DNS-aware policy closes the DNS path")
	}
	if c := checkEgress(map[string]string{"app": "web"}, strict, false); c.Isolated {
		t.Fatal("policy selects another app")
	}
	open := pols(t, `[{"metadata":{"name":"allow-all"},"spec":{"podSelector":{},"policyTypes":["Egress"],"egress":[{"to":[{"ipBlock":{"cidr":"0.0.0.0/0"}}]}]}}]`)
	if c := checkEgress(agent, open, false); !c.Isolated || !c.Open {
		t.Fatalf("0.0.0.0/0 on all ports is open: %+v", c)
	}
	ingressOnly := pols(t, `[{"metadata":{"name":"in"},"spec":{"podSelector":{},"policyTypes":["Ingress"]}}]`)
	if c := checkEgress(agent, ingressOnly, false); c.Isolated || !c.DNSOpen {
		t.Fatalf("ingress-only policies leave egress open: %+v", c)
	}
}

// matchExpressions are evaluated (a policy for other pods is not credited), an unknown operator selects nothing, and
// "anywhere" is recognised behind excepts, split halves, port ranges and port-less rules.
func TestCheckEgressSelectorsAndOpenForms(t *testing.T) {
	agent := map[string]string{"app": "support", "tier": "ai"}
	byExpr := func(op, vals string) []netpol {
		return pols(t, `[{"metadata":{"name":"x"},"spec":{"podSelector":{"matchExpressions":[{"key":"app","operator":"`+op+`","values":`+vals+`}]},
		  "policyTypes":["Egress"],"egress":[{"to":[{"ipBlock":{"cidr":"10.0.0.0/8"}}],"ports":[{"port":443}]}]}}]`)
	}
	for _, c := range []struct {
		op, vals string
		isolated bool
	}{
		{"In", `["web"]`, false}, {"In", `["support"]`, true}, {"NotIn", `["support"]`, false}, {"NotIn", `["web"]`, true},
		{"Exists", `[]`, true}, {"DoesNotExist", `[]`, false}, {"Matches", `["support"]`, false},
	} {
		if got := checkEgress(agent, byExpr(c.op, c.vals), false).Isolated; got != c.isolated {
			t.Errorf("%s %s: isolated=%v", c.op, c.vals, got)
		}
	}
	for name, js := range map[string]string{
		"except":    `{"to":[{"ipBlock":{"cidr":"0.0.0.0/0","except":["10.0.0.0/8"]}}]}`,
		"halves":    `{"to":[{"ipBlock":{"cidr":"0.0.0.0/1"}},{"ipBlock":{"cidr":"128.0.0.0/1"}}]}`,
		"port-less": `{"to":[{"ipBlock":{"cidr":"0.0.0.0/0"}}],"ports":[{"protocol":"TCP"}]}`,
	} {
		p := pols(t, `[{"metadata":{"name":"p"},"spec":{"podSelector":{},"policyTypes":["Egress"],"egress":[`+js+`]}}]`)
		if c := checkEgress(agent, p, false); !c.Open {
			t.Errorf("%s: not seen as open: %+v", name, c)
		}
	}
	rng := pols(t, `[{"metadata":{"name":"r"},"spec":{"podSelector":{},"policyTypes":["Egress"],"egress":[{"ports":[{"port":1,"endPort":1024}]}]}}]`)
	if c := checkEgress(agent, rng, false); !c.Metadata || !c.DNSOpen {
		t.Errorf("a port range covering 80 and 53 reaches metadata and DNS: %+v", c)
	}
	named := pols(t, `[{"metadata":{"name":"n"},"spec":{"podSelector":{},"policyTypes":["Egress"],"egress":[{"ports":[{"port":"http"}]}]}}]`)
	if c := checkEgress(agent, named, false); !c.Metadata {
		t.Errorf("a named port may be 80: %+v", c)
	}
}

// ingressIsolated reads the from-rules: a policy admitting every source does not isolate, whatever its type says.
func TestIngressIsolatedFromRules(t *testing.T) {
	agent := map[string]string{"app": "support"}
	for js, want := range map[string]bool{
		`"ingress":[{"from":[{"namespaceSelector":{"matchLabels":{"team":"ai"}}}]}]`: true,
		`"ingress":[]`:   true, // deny all
		`"ingress":[{}]`: false,
		`"ingress":[{"from":[{"namespaceSelector":{}}]}]`:          false,
		`"ingress":[{"from":[{"ipBlock":{"cidr":"0.0.0.0/0"}}]}]`:  false,
		`"ingress":[{"from":[{"ipBlock":{"cidr":"10.0.0.0/8"}}]}]`: true,
	} {
		p := pols(t, `[{"metadata":{"name":"i"},"spec":{"podSelector":{},"policyTypes":["Ingress"],`+js+`}}]`)
		if got := ingressIsolated(agent, p); got != want {
			t.Errorf("%s: isolated=%v, want %v", js, got, want)
		}
	}
}
