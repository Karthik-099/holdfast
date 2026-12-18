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
