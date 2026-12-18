package kubernetes

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Karthik-099/holdfast/pkg/integration"
)

// AI infrastructure next to the agents: model servers, notebooks, Ray, vector stores and the NVIDIA GPU stack.
// Everything is judged from objects the runner can list (Services, Ingresses, workloads); nothing is probed.

// aiProduct is a well-known AI service, recognised by image (or by a port only it uses).
type aiProduct struct {
	Name     string
	Category string   // model-server | compute | notebook | agent-builder | ml-platform | app | vector-db
	Images   []string // lower-case image substrings
	Ports    []int    // default ports
	Distinct bool     // the ports identify the product even without a visible workload (KubeRay pods, Helm charts)
	// Auth: env var names or argument substrings that show authentication is configured (names only, never values).
	// nil with AuthUnknown false means the product has no built-in authentication.
	Auth        []string
	AuthUnknown bool           // authentication lives in code or config files discovery cannot see
	AuthOff     *regexp.Regexp // auth is on by default; an argument matching this turns it off
}

var aiProducts = []aiProduct{
	{Name: "Ollama", Category: "model-server", Images: []string{"ollama"}, Ports: []int{11434}, Distinct: true},
	{Name: "vLLM", Category: "model-server", Images: []string{"vllm"}, Ports: []int{8000}, Auth: []string{"VLLM_API_KEY", "--api-key"}},
	{Name: "Ray", Category: "compute", Images: []string{"rayproject/ray"}, Ports: []int{8265, 10001}, Distinct: true, AuthUnknown: true},
	{Name: "Jupyter", Category: "notebook", Images: []string{"jupyter"}, Ports: []int{8888}, Distinct: true,
		AuthOff: regexp.MustCompile(`(?i)\.(token|password)=(''|""|\s*$)`)},
	{Name: "Langflow", Category: "agent-builder", Images: []string{"langflow"}, Ports: []int{7860}, Auth: []string{"LANGFLOW_AUTO_LOGIN", "LANGFLOW_SUPERUSER"}},
	{Name: "MLflow", Category: "ml-platform", Images: []string{"mlflow"}, Ports: []int{5000}, Auth: []string{"MLFLOW_AUTH_CONFIG_PATH", "basic-auth"}},
	{Name: "Gradio", Category: "app", Images: []string{"gradio"}, Ports: []int{7860}, AuthUnknown: true},
	{Name: "Qdrant", Category: "vector-db", Images: []string{"qdrant"}, Ports: []int{6333, 6334}, Distinct: true, Auth: []string{"QDRANT__SERVICE__API_KEY"}},
	{Name: "Weaviate", Category: "vector-db", Images: []string{"weaviate"}, Ports: []int{8080, 50051}, Auth: []string{"AUTHENTICATION_APIKEY_ENABLED", "AUTHENTICATION_OIDC_ENABLED"}},
	{Name: "Chroma", Category: "vector-db", Images: []string{"chromadb"}, Ports: []int{8000}, Auth: []string{"CHROMA_SERVER_AUTHN_PROVIDER", "CHROMA_SERVER_AUTH_PROVIDER"}},
	{Name: "Milvus", Category: "vector-db", Images: []string{"milvus"}, Ports: []int{19530, 9091}, Distinct: true, AuthUnknown: true},
}

type kindWorkload struct {
	kind string // deployments | statefulsets | daemonsets
	w    *workload
}

type k8sService struct {
	Metadata rbacMeta `json:"metadata"`
	Spec     struct {
		Type     string            `json:"type"`
		Selector map[string]string `json:"selector"`
		Ports    []struct {
			Name       string `json:"name"`
			Port       int    `json:"port"`
			TargetPort any    `json:"targetPort"`
		} `json:"ports"`
	} `json:"spec"`
}

type ingressBackend struct {
	Service *struct {
		Name string `json:"name"`
	} `json:"service"`
}

type k8sIngress struct {
	Metadata rbacMeta `json:"metadata"`
	Spec     struct {
		DefaultBackend *ingressBackend `json:"defaultBackend"`
		Rules          []struct {
			HTTP *struct {
				Paths []struct {
					Backend ingressBackend `json:"backend"`
				} `json:"paths"`
			} `json:"http"`
		} `json:"rules"`
	} `json:"spec"`
}

// aiInventory collects what the AI-infrastructure checks need while the agent scan walks the namespaces.
type aiInventory struct {
	workloads []kindWorkload
	services  []k8sService
	ingresses []k8sIngress
}

// list reads DaemonSets, Services and Ingresses of one namespace ("" for all). These need the discovery RBAC added
// with the AI-infrastructure checks; an older chart without it answers 403 and the checks see less, not fail.
func (inv *aiInventory) list(ctx context.Context, c *client, ns string, q url.Values) {
	core, apps, netw := "/api/v1", "/apis/apps/v1", "/apis/networking.k8s.io/v1"
	if ns != "" {
		e := "/namespaces/" + url.PathEscape(ns)
		core, apps, netw = core+e, apps+e, netw+e
	}
	var ds workloadList
	if c.get(ctx, apps+"/daemonsets", q, &ds) == nil {
		for i := range ds.Items {
			inv.workloads = append(inv.workloads, kindWorkload{"daemonsets", &ds.Items[i]})
		}
	}
	var svcs struct {
		Items []k8sService `json:"items"`
	}
	if c.get(ctx, core+"/services", nil, &svcs) == nil {
		inv.services = append(inv.services, svcs.Items...)
	}
	var ings struct {
		Items []k8sIngress `json:"items"`
	}
	if c.get(ctx, netw+"/ingresses", nil, &ings) == nil {
		inv.ingresses = append(inv.ingresses, ings.Items...)
	}
}

// targets returns agents (with GPU findings added) plus AI services, GPU workloads and the GPU stack.
func (inv *aiInventory) targets(agents []integration.Target, policies map[string][]netpol) []integration.Target {
	out := agents
	byRef := map[string]int{}
	for i := range out {
		byRef[out[i].Ref] = i
	}
	// which Ingresses route to which Service
	routed := map[string][]string{}
	for _, ing := range inv.ingresses {
		var backends []*ingressBackend
		if ing.Spec.DefaultBackend != nil {
			backends = append(backends, ing.Spec.DefaultBackend)
		}
		for _, r := range ing.Spec.Rules {
			if r.HTTP != nil {
				for j := range r.HTTP.Paths {
					backends = append(backends, &r.HTTP.Paths[j].Backend)
				}
			}
		}
		for _, b := range backends {
			if b.Service != nil {
				k := ing.Metadata.Namespace + "/" + b.Service.Name
				if n := ing.Metadata.Namespace + "/" + ing.Metadata.Name; !slices.Contains(routed[k], n) {
					routed[k] = append(routed[k], n)
				}
			}
		}
	}
	for i := range inv.services {
		if t, ok := inv.serviceTarget(&inv.services[i], routed, policies); ok {
			out = append(out, t)
		}
	}
	for _, kw := range inv.workloads {
		w := kw.w
		where := w.Metadata.Namespace + "/" + w.Metadata.Name
		k := strings.TrimSuffix(kw.kind, "s")
		for _, ct := range slices.Concat(w.Spec.Template.Spec.Containers, w.Spec.Template.Spec.InitContainers) {
			if f, ok := nvidiaScape(ct.Image); ok {
				out = append(out, integration.Target{Kind: "k8s-gpu-stack", Name: where, Ref: "gpu-stack/" + k + "/" + where,
					Attributes: map[string]any{"namespace": w.Metadata.Namespace, "workload": w.Metadata.Name, "kind": k, "images": []string{ct.Image}},
					Signals:    []string{"image:" + ct.Image}, Findings: []integration.Finding{f}})
				break // one target per workload: refs must be unique
			}
		}
		if f, ok := gpuPrivileged(w); ok {
			if i, isAgent := byRef[k+"/"+where]; isAgent {
				out[i].Findings = append(out[i].Findings, f)
				continue
			}
			out = append(out, integration.Target{Kind: "k8s-gpu-workload", Name: where, Ref: "gpu/" + k + "/" + where,
				Attributes: map[string]any{"namespace": w.Metadata.Namespace, "workload": w.Metadata.Name, "kind": k, "images": images(w)},
				Signals:    []string{"gpu:nvidia.com/gpu"}, Findings: []integration.Finding{f}})
		}
	}
	return out
}

func images(w *workload) []string {
	out := make([]string, 0, len(w.Spec.Template.Spec.Containers))
	for _, ct := range w.Spec.Template.Spec.Containers {
		out = append(out, ct.Image)
	}
	return out
}

func (inv *aiInventory) selected(s *k8sService) []*workload {
	if len(s.Spec.Selector) == 0 {
		return nil
	}
	var out []*workload
	for _, kw := range inv.workloads {
		if kw.w.Metadata.Namespace != s.Metadata.Namespace {
			continue
		}
		labels := kw.w.Spec.Template.Metadata.Labels
		match := true
		for k, v := range s.Spec.Selector {
			if labels[k] != v {
				match = false
				break
			}
		}
		if match {
			out = append(out, kw.w)
		}
	}
	return out
}

// identify names the product behind a Service: by the images of the pods it selects, else by a distinctive port.
func identify(s *k8sService, ws []*workload) (*aiProduct, []string) {
	imgs := make([]string, 0, len(ws))
	for _, w := range ws {
		imgs = append(imgs, images(w)...)
	}
	for i := range aiProducts {
		p := &aiProducts[i]
		for _, img := range imgs {
			for _, frag := range p.Images {
				if strings.Contains(strings.ToLower(img), frag) {
					return p, imgs
				}
			}
		}
	}
	for i := range aiProducts {
		if p := &aiProducts[i]; p.Distinct {
			for _, port := range servicePorts(s) {
				if slices.Contains(p.Ports, port) {
					return p, imgs
				}
			}
		}
	}
	return nil, imgs
}

func servicePorts(s *k8sService) []int {
	var out []int
	for _, p := range s.Spec.Ports {
		out = append(out, p.Port)
		if f, ok := p.TargetPort.(float64); ok {
			out = append(out, int(f))
		}
	}
	return out
}

// authMissing reports whether none of the selected workloads shows the product's authentication; known is false
// when that cannot be told from names and arguments.
func authMissing(p *aiProduct, ws []*workload) (missing, known bool) {
	if len(ws) == 0 || p.AuthUnknown {
		return false, false
	}
	for _, w := range ws {
		for _, ct := range w.Spec.Template.Spec.Containers {
			words := slices.Concat(ct.Command, ct.Args)
			for _, e := range ct.Env {
				words = append(words, e.Name)
			}
			for _, word := range words {
				if p.AuthOff != nil && p.AuthOff.MatchString(word) {
					return true, true
				}
				for _, hint := range p.Auth {
					if strings.Contains(strings.ToLower(word), strings.ToLower(hint)) {
						return false, true
					}
				}
			}
		}
	}
	return p.AuthOff == nil, true // auth-by-default products are fine unless turned off
}

func (inv *aiInventory) serviceTarget(s *k8sService, routed map[string][]string, policies map[string][]netpol) (integration.Target, bool) {
	ws := inv.selected(s)
	p, imgs := identify(s, ws)
	if p == nil {
		return integration.Target{}, false
	}
	ns, where := s.Metadata.Namespace, s.Metadata.Namespace+"/"+s.Metadata.Name
	var exposure []string
	if s.Spec.Type == "LoadBalancer" || s.Spec.Type == "NodePort" {
		exposure = append(exposure, s.Spec.Type+" Service")
	}
	for _, ing := range routed[where] {
		exposure = append(exposure, "Ingress "+ing)
	}
	isolated := ingressIsolated(s.Spec.Selector, policies[ns])
	var workloads []string
	for _, w := range ws {
		workloads = append(workloads, w.Metadata.Name)
	}
	t := integration.Target{Kind: "k8s-ai-service", Name: where, Ref: "ai-service/" + where,
		Signals: []string{"ai-service:" + strings.ToLower(p.Name)},
		Attributes: map[string]any{"namespace": ns, "service": s.Metadata.Name, "product": p.Name, "category": p.Category,
			"ports": servicePorts(s), "service_type": orDefault(s.Spec.Type, "ClusterIP"), "exposure": exposure, "images": imgs,
			"workloads": workloads, "ingress_isolated": isolated}}
	missing, known := authMissing(p, ws)
	if known {
		t.Attributes["auth_configured"] = !missing
	}
	authNote := "Put an authenticating proxy in front of it."
	if missing && p.Auth == nil && p.AuthOff == nil {
		authNote = p.Name + " has no built-in authentication, so anyone who reaches it can use it."
	}
	if len(exposure) > 0 {
		t.Findings = append(t.Findings, integration.Finding{Severity: integration.SevHigh, Rule: "k8s/ai-service-exposed",
			Title:  fmt.Sprintf("%s reachable from outside the cluster (%s)", p.Name, where),
			Detail: fmt.Sprintf("Exposed through %s. %s Keep it ClusterIP, or restrict the load balancer with loadBalancerSourceRanges and authenticate at the Ingress.", strings.Join(exposure, ", "), authNote)})
	}
	if missing {
		sev := integration.SevMedium
		if len(exposure) > 0 {
			sev = integration.SevHigh
		}
		t.Findings = append(t.Findings, integration.Finding{Severity: sev, Rule: "k8s/ai-service-no-auth",
			Title:  "No authentication visible on " + p.Name + " (" + where + ")",
			Detail: fmt.Sprintf("No setting that enables authentication (%s) is visible in the workload spec; any pod that can reach it can query or change it. %s", authHint(p), authNote)})
	}
	if p.Name == "Ray" && slices.Contains(servicePorts(s), 8265) && (len(exposure) > 0 || !isolated) {
		where := "any pod in the cluster"
		if len(exposure) > 0 {
			where = "outside the cluster through " + strings.Join(exposure, ", ")
		}
		t.Findings = append(t.Findings, integration.Finding{Severity: integration.SevCritical, Rule: "k8s/ray-jobs-api-exposed",
			Title: "Ray Jobs API reachable from " + where,
			Detail: "The Ray dashboard port (8265) accepts job submissions without authentication, which run arbitrary code on the cluster (CVE-2023-48022, exploited in the ShadowRay 2.0 campaign, Oligo, Nov 2025). " +
				"Keep the head Service ClusterIP, add a NetworkPolicy that admits 8265/10001 only from the namespaces that submit jobs, and reach the dashboard with kubectl port-forward."})
	}
	return t, true
}

func authHint(p *aiProduct) string {
	switch {
	case p.AuthOff != nil:
		return "token or password, which was set empty"
	case p.Auth == nil:
		return "the product has none"
	default:
		return strings.Join(p.Auth, ", ")
	}
}

// --- GPU ---

// Fixed versions from NVIDIA security bulletin 5659 (CVE-2025-23266 "NVIDIAScape", CVE-2025-23267):
// NVIDIA Container Toolkit 1.17.8 and NVIDIA GPU Operator 25.3.1. https://nvidia.custhelp.com/app/answers/detail/a_id/5659
var nvidiaFixed = []struct {
	component, image string
	fixed            [3]int
}{
	{"NVIDIA Container Toolkit", "nvidia/k8s/container-toolkit:", [3]int{1, 17, 8}},
	{"NVIDIA GPU Operator", "nvidia/gpu-operator:", [3]int{25, 3, 1}},
}

func nvidiaScape(image string) (integration.Finding, bool) {
	img := strings.ToLower(image)
	for _, c := range nvidiaFixed {
		i := strings.Index(img, c.image)
		if i < 0 {
			continue
		}
		tag := img[i+len(c.image):]
		v, ok := parseVersion(tag)
		if !ok || !older(v, c.fixed) {
			return integration.Finding{}, false
		}
		fixed := fmt.Sprintf("%d.%d.%d", c.fixed[0], c.fixed[1], c.fixed[2])
		return integration.Finding{Severity: integration.SevCritical, Rule: "k8s/nvidiascape",
			Title: fmt.Sprintf("%s %s is vulnerable to NVIDIAScape (CVE-2025-23266)", c.component, strings.TrimPrefix(tag, "v")),
			Detail: fmt.Sprintf("A malicious container image can abuse the toolkit's OCI createContainer hook to run code as root on the GPU node, escaping to other tenants' models and data. Upgrade to %s %s or later (NVIDIA bulletin 5659); until then disable the enable-cuda-compat-lib-hook feature.",
				c.component, fixed)}, true
	}
	return integration.Finding{}, false
}

// parseVersion reads "v1.17.7-ubuntu20.04" as [1 17 7]; digests and non-numeric tags are not versions.
func parseVersion(tag string) ([3]int, bool) {
	var v [3]int
	tag = strings.TrimPrefix(tag, "v")
	if i := strings.IndexAny(tag, "-@+"); i >= 0 {
		tag = tag[:i]
	}
	parts := strings.Split(tag, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return v, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			return v, false
		}
		v[i] = n
	}
	return v, true
}

func older(v, fixed [3]int) bool {
	for i := range v {
		if v[i] != fixed[i] {
			return v[i] < fixed[i]
		}
	}
	return false
}

// gpuPrivileged flags a workload that gets an NVIDIA GPU and runs a privileged container.
func gpuPrivileged(w *workload) (integration.Finding, bool) {
	gpu, priv := false, ""
	for _, ct := range w.Spec.Template.Spec.Containers {
		if ct.Resources.Limits["nvidia.com/gpu"] != nil || ct.Resources.Requests["nvidia.com/gpu"] != nil {
			gpu = true
		}
		if sc := ct.SecurityContext; sc != nil && sc.Privileged != nil && *sc.Privileged {
			priv = ct.Name
		}
	}
	if !gpu || priv == "" {
		return integration.Finding{}, false
	}
	return integration.Finding{Severity: integration.SevHigh, Rule: "k8s/gpu-privileged", Title: "Privileged container " + priv + " on a GPU node",
		Detail: "GPU nodes often run other teams' models and data; a privileged container there owns the node and the driver stack. The NVIDIA device plugin hands out GPUs without privileged mode, so drop it."}, true
}

// --- identity and metadata ---

func metadataFinding(name string) integration.Finding {
	return integration.Finding{Severity: integration.SevHigh, Rule: "k8s/metadata-reachable", Title: name + " can reach the cloud metadata endpoint",
		Detail: "Egress to 169.254.169.254 is allowed, so an injected instruction can fetch the node's cloud credentials (the Unit 42 \"Double Agents\" path). Deny it in an egress NetworkPolicy (ipBlock except 169.254.169.254/32), and block it at the node too: IMDSv2 with hop limit 1 on AWS, Workload Identity on GKE."}
}

// identityFindings flags agents that share a service account, or run as their namespace's default one.
func identityFindings(out []integration.Target) {
	bySA := map[string][]int{}
	for i := range out {
		if out[i].Kind != "k8s-deployment" && out[i].Kind != "k8s-statefulset" {
			continue
		}
		ns, _ := out[i].Attributes["namespace"].(string)
		sa, _ := out[i].Attributes["service_account"].(string)
		bySA[ns+"/"+sa] = append(bySA[ns+"/"+sa], i)
		if sa == "default" {
			out[i].Findings = append(out[i].Findings, integration.Finding{Severity: integration.SevMedium, Rule: "k8s/agent-default-sa",
				Title:  "Agent runs as the default service account of " + ns,
				Detail: "Every pod without its own identity shares this account, so any grant added for them is also the agent's. Give the agent a dedicated ServiceAccount with only what it needs."})
		}
	}
	for key, idx := range bySA {
		if len(idx) < 2 {
			continue
		}
		var names []string
		for _, i := range idx {
			names = append(names, out[i].Name)
		}
		slices.Sort(names)
		for _, i := range idx {
			out[i].Findings = append(out[i].Findings, integration.Finding{Severity: integration.SevMedium, Rule: "k8s/agent-shared-identity",
				Title:  fmt.Sprintf("%d agents share service account %s", len(idx), key),
				Detail: "Agents " + strings.Join(names, ", ") + " use the same identity: compromising one grants the others' permissions, and audit logs cannot tell them apart. Give each agent its own ServiceAccount."})
		}
	}
}
