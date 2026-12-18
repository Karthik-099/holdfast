package kubernetes

import (
	"encoding/json"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/integration"
)

func decode[T any](t *testing.T, js string) []T {
	t.Helper()
	var out []T
	if err := json.Unmarshal([]byte(js), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func rulesOf(t integration.Target) []string {
	var out []string
	for _, f := range t.Findings {
		out = append(out, f.Rule)
	}
	sort.Strings(out)
	return out
}

func TestAIInfrastructure(t *testing.T) {
	ws := decode[workload](t, `[
	 {"metadata":{"name":"ollama","namespace":"ml"},"spec":{"template":{"metadata":{"labels":{"app":"ollama"}},"spec":{"containers":[{"name":"o","image":"ollama/ollama:0.6.2"}]}}}},
	 {"metadata":{"name":"qdrant","namespace":"ml"},"spec":{"template":{"metadata":{"labels":{"app":"qdrant"}},"spec":{"containers":[{"name":"q","image":"qdrant/qdrant:v1.13.0",
	   "env":[{"name":"QDRANT__SERVICE__API_KEY","valueFrom":{"secretKeyRef":{"name":"q","key":"k"}}}]}]}}}},
	 {"metadata":{"name":"notebook","namespace":"ml"},"spec":{"template":{"metadata":{"labels":{"app":"nb"}},"spec":{"containers":[{"name":"nb","image":"quay.io/jupyter/base-notebook:2025-01-01",
	   "args":["start-notebook.py","--IdentityProvider.token=''"]}]}}}},
	 {"metadata":{"name":"trainer","namespace":"ml"},"spec":{"template":{"spec":{"containers":[{"name":"t","image":"registry.example/trainer:1",
	   "resources":{"limits":{"nvidia.com/gpu":1}},"securityContext":{"privileged":true}}]}}}},
	 {"metadata":{"name":"gpu-operator","namespace":"gpu-operator"},"spec":{"template":{"spec":{"containers":[{"name":"op","image":"nvcr.io/nvidia/gpu-operator:v25.3.0"}]}}}},
	 {"metadata":{"name":"nvidia-container-toolkit-daemonset","namespace":"gpu-operator"},"spec":{"template":{"spec":{"containers":[{"name":"tk","image":"nvcr.io/nvidia/k8s/container-toolkit:v1.17.8-ubuntu20.04"}]}}}}]`)
	inv := &aiInventory{
		workloads: []kindWorkload{{"deployments", &ws[0]}, {"statefulsets", &ws[1]}, {"deployments", &ws[2]}, {"deployments", &ws[3]}, {"deployments", &ws[4]}, {"daemonsets", &ws[5]}},
		services: decode[k8sService](t, `[
		 {"metadata":{"name":"ollama","namespace":"ml"},"spec":{"type":"LoadBalancer","selector":{"app":"ollama"},"ports":[{"port":11434}]}},
		 {"metadata":{"name":"qdrant","namespace":"ml"},"spec":{"selector":{"app":"qdrant"},"ports":[{"port":6333}]}},
		 {"metadata":{"name":"nb","namespace":"ml"},"spec":{"selector":{"app":"nb"},"ports":[{"port":80,"targetPort":8888}]}},
		 {"metadata":{"name":"raycluster-head-svc","namespace":"ml"},"spec":{"selector":{"ray.io/node-type":"head"},"ports":[{"name":"dashboard","port":8265},{"port":10001}]}},
		 {"metadata":{"name":"web","namespace":"ml"},"spec":{"selector":{"app":"web"},"ports":[{"port":80}]}}]`),
		ingresses: decode[k8sIngress](t, `[{"metadata":{"name":"lab","namespace":"ml"},"spec":{"rules":[{"http":{"paths":[{"backend":{"service":{"name":"nb"}}}]}}]}}]`),
	}
	agent := integration.Target{Kind: "k8s-deployment", Name: "ml/trainer", Ref: "deployment/ml/trainer"}
	out := inv.targets([]integration.Target{agent}, map[string][]netpol{})
	got := map[string]string{}
	for _, tg := range out {
		got[tg.Ref] = strings.Join(rulesOf(tg), ",")
	}
	want := map[string]string{
		"deployment/ml/trainer":                          "k8s/gpu-privileged", // added to the agent, no separate GPU target
		"ai-service/ml/ollama":                           "k8s/ai-service-exposed,k8s/ai-service-no-auth",
		"ai-service/ml/qdrant":                           "",
		"ai-service/ml/nb":                               "k8s/ai-service-exposed,k8s/ai-service-no-auth",
		"ai-service/ml/raycluster-head-svc":              "k8s/ray-jobs-api-exposed",
		"gpu-stack/deployment/gpu-operator/gpu-operator": "k8s/nvidiascape",
	}
	if len(got) != len(want) {
		t.Fatalf("targets %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %q want %q", k, got[k], v)
		}
	}
	for _, tg := range out {
		if tg.Ref == "ai-service/ml/ollama" {
			if tg.Attributes["product"] != "Ollama" || tg.Findings[1].Severity != integration.SevHigh || !strings.Contains(tg.Findings[0].Detail, "no built-in authentication") {
				t.Errorf("ollama: %+v", tg)
			}
		}
	}

	// a NetworkPolicy that isolates the Ray head closes the in-cluster path
	pol := pols(t, `[{"metadata":{"name":"ray-in"},"spec":{"podSelector":{"matchLabels":{"ray.io/node-type":"head"}},"policyTypes":["Ingress"]}}]`)
	for _, tg := range inv.targets(nil, map[string][]netpol{"ml": pol}) {
		if tg.Ref == "ai-service/ml/raycluster-head-svc" && len(tg.Findings) != 0 {
			t.Fatalf("isolated Ray head: %+v", tg.Findings)
		}
	}
}

func TestNVIDIAScapeVersions(t *testing.T) {
	for img, vuln := range map[string]bool{
		"nvcr.io/nvidia/k8s/container-toolkit:v1.17.7-ubuntu20.04":   true,
		"nvcr.io/nvidia/k8s/container-toolkit:v1.17.8-ubi8":          false,
		"nvcr.io/nvidia/k8s/container-toolkit:v1.18.0":               false,
		"nvcr.io/nvidia/k8s/container-toolkit:1.16.2":                true,
		"nvcr.io/nvidia/gpu-operator:v25.3.1":                        false,
		"nvcr.io/nvidia/gpu-operator:v24.9.2":                        true,
		"nvcr.io/nvidia/gpu-operator@sha256:abc":                     false, // no tag: unknown, not reported
		"nvcr.io/nvidia/cloud-native/gpu-operator-validator:v25.3.0": false,
	} {
		if _, got := nvidiaScape(img); got != vuln {
			t.Errorf("%s: got %v want %v", img, got, vuln)
		}
	}
}

func TestIdentityFindings(t *testing.T) {
	ag := func(name, sa string) integration.Target {
		return integration.Target{Kind: "k8s-deployment", Name: "ai/" + name, Attributes: map[string]any{"namespace": "ai", "service_account": sa}}
	}
	out := []integration.Target{ag("a", "agents"), ag("b", "agents"), ag("c", "default"), ag("d", "d-sa")}
	identityFindings(out)
	got := []string{strings.Join(rulesOf(out[0]), ","), strings.Join(rulesOf(out[1]), ","), strings.Join(rulesOf(out[2]), ","), strings.Join(rulesOf(out[3]), ",")}
	if !slices.Equal(got, []string{"k8s/agent-shared-identity", "k8s/agent-shared-identity", "k8s/agent-default-sa", ""}) {
		t.Fatalf("%q", got)
	}
}

func TestMetadataEgress(t *testing.T) {
	agent := map[string]string{"app": "support"}
	if !checkEgress(agent, nil, false).Metadata {
		t.Fatal("no policy: metadata reachable")
	}
	blocked := pols(t, `[{"metadata":{"name":"e"},"spec":{"podSelector":{},"policyTypes":["Egress"],"egress":[{"to":[{"ipBlock":{"cidr":"0.0.0.0/0","except":["169.254.169.254/32"]}}]}]}}]`)
	if checkEgress(agent, blocked, false).Metadata {
		t.Fatal("except excludes the metadata IP")
	}
	linkLocal := pols(t, `[{"metadata":{"name":"e"},"spec":{"podSelector":{},"policyTypes":["Egress"],"egress":[{"to":[{"ipBlock":{"cidr":"169.254.0.0/16"}}],"ports":[{"port":80}]}]}}]`)
	if !checkEgress(agent, linkLocal, false).Metadata {
		t.Fatal("169.254.0.0/16 on 80 reaches metadata")
	}
	httpsOnly := pols(t, `[{"metadata":{"name":"e"},"spec":{"podSelector":{},"policyTypes":["Egress"],"egress":[{"ports":[{"port":443}]}]}}]`)
	if checkEgress(agent, httpsOnly, false).Metadata {
		t.Fatal("443 only does not reach metadata on 80")
	}
}
