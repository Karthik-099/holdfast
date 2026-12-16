// Package kubernetes discovers AI agent workloads in a Kubernetes cluster through the API server.
// By default it uses the runner's in-cluster service account (read-only RBAC from the Helm chart).
package kubernetes

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"

	"github.com/Karthik-099/holdfast/pkg/integration"
)

// In-cluster defaults defined by Kubernetes for every pod with a mounted service account.
var (
	saDir   = "/var/run/secrets/kubernetes.io/serviceaccount"
	envHost = "KUBERNETES_SERVICE_HOST"
	envPort = "KUBERNETES_SERVICE_PORT"
)

type Provider struct{}

func init() { integration.Register(Provider{}) }

func (Provider) Spec() integration.Spec {
	return integration.Spec{
		Provider: "kubernetes", Name: "Kubernetes", Category: "Kubernetes",
		Description: "Finds agent workloads (Deployments, StatefulSets) by LLM credentials, images, MCP sidecars and labels, and flags missing egress policy, plaintext secrets and privileged containers.",
		Discovers:   []string{"k8s-deployment", "k8s-statefulset"},
		Permissions: "Read-only: get/list deployments, statefulsets (apps) and networkpolicies (networking.k8s.io). The runner Helm chart creates this ClusterRole.",
		Fields: []integration.Field{
			{Key: "namespaces", Label: "Namespaces", Type: integration.Text, Placeholder: "ai, agents", Help: "Comma-separated. Empty scans all namespaces the runner can read."},
			{Key: "label_selector", Label: "Label selector", Type: integration.Text, Placeholder: "team=ml", Help: "Optional Kubernetes label selector to narrow discovery."},
			{Key: "api_server", Label: "API server URL", Type: integration.Text, Placeholder: "https://10.0.0.1:443", Help: "Leave empty to use the runner's own cluster (in-cluster service account)."},
			{Key: "token", Label: "Bearer token", Type: integration.Secret, Help: "Only for a remote cluster. In-cluster runners use their service account."},
			{Key: "ca_cert", Label: "CA certificate (PEM)", Type: integration.TextArea, Help: "Only for a remote cluster with a private CA."},
		},
	}
}

type client struct {
	base  string
	token string
	http  *http.Client
}

func newClient(env integration.Env) (*client, error) {
	c := &client{base: strings.TrimRight(env.Get("api_server", ""), "/"), token: env.Get("token", "")}
	caPEM := []byte(env.Get("ca_cert", ""))
	if c.base == "" {
		host, port := os.Getenv(envHost), os.Getenv(envPort)
		if host == "" {
			return nil, errors.New("not running in a cluster: set api_server and token")
		}
		c.base = "https://" + joinHostPort(host, port)
		tok, err := os.ReadFile(saDir + "/token")
		if err != nil {
			return nil, fmt.Errorf("read service account token: %w", err)
		}
		c.token = strings.TrimSpace(string(tok))
		if len(caPEM) == 0 {
			caPEM, _ = os.ReadFile(saDir + "/ca.crt")
		}
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if len(caPEM) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("ca_cert: no certificates found")
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	c.http = &http.Client{Transport: tr} // bounded by the task context (runner task_timeout)
	return c, nil
}

func joinHostPort(h, p string) string {
	if strings.Contains(h, ":") {
		h = "[" + h + "]"
	}
	if p == "" {
		return h
	}
	return h + ":" + p
}

func (c *client) get(ctx context.Context, path string, q url.Values, out any) error {
	u := c.base + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		return fmt.Errorf("GET %s: %s %s", path, resp.Status, strings.TrimSpace(string(b)))
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func (p Provider) Test(ctx context.Context, env integration.Env) (integration.TestResult, error) {
	c, err := newClient(env)
	if err != nil {
		return integration.TestResult{Message: err.Error()}, nil
	}
	var v struct{ GitVersion string }
	if err := c.get(ctx, "/version", nil, &v); err != nil {
		return integration.TestResult{Message: "cannot reach API server: " + err.Error()}, nil
	}
	var list struct{ Items []json.RawMessage }
	if err := c.get(ctx, "/apis/apps/v1/deployments", url.Values{"limit": {"1"}}, &list); err != nil {
		return integration.TestResult{Message: "connected, but cannot list deployments (check RBAC): " + err.Error()}, nil
	}
	return integration.TestResult{OK: true, Message: "Connected to Kubernetes " + v.GitVersion, Details: map[string]any{"version": v.GitVersion, "api_server": c.base}}, nil
}

// --- discovery ---

type workloadList struct {
	Items []workload `json:"items"`
}

type workload struct {
	Metadata struct {
		Name        string            `json:"name"`
		Namespace   string            `json:"namespace"`
		Labels      map[string]string `json:"labels"`
		Annotations map[string]string `json:"annotations"`
	} `json:"metadata"`
	Spec struct {
		Replicas *int `json:"replicas"`
		Template struct {
			Metadata struct {
				Labels map[string]string `json:"labels"`
			} `json:"metadata"`
			Spec podSpec `json:"spec"`
		} `json:"template"`
	} `json:"spec"`
}

type podSpec struct {
	ServiceAccountName           string      `json:"serviceAccountName"`
	AutomountServiceAccountToken *bool       `json:"automountServiceAccountToken"`
	HostNetwork                  bool        `json:"hostNetwork"`
	Containers                   []container `json:"containers"`
	InitContainers               []container `json:"initContainers"`
	SecurityContext              *struct {
		RunAsNonRoot *bool `json:"runAsNonRoot"`
	} `json:"securityContext"`
}

type container struct {
	Name  string `json:"name"`
	Image string `json:"image"`
	Env   []struct {
		Name      string          `json:"name"`
		Value     string          `json:"value"`
		ValueFrom json.RawMessage `json:"valueFrom"`
	} `json:"env"`
	EnvFrom []struct {
		SecretRef *struct {
			Name string `json:"name"`
		} `json:"secretRef"`
	} `json:"envFrom"`
	SecurityContext *struct {
		Privileged               *bool `json:"privileged"`
		RunAsNonRoot             *bool `json:"runAsNonRoot"`
		AllowPrivilegeEscalation *bool `json:"allowPrivilegeEscalation"`
	} `json:"securityContext"`
}

func (p Provider) Discover(ctx context.Context, env integration.Env) ([]integration.Target, error) {
	c, err := newClient(env)
	if err != nil {
		return nil, err
	}
	nss := env.List("namespaces")
	if len(nss) == 0 {
		nss = []string{""} // all namespaces
	}
	q := url.Values{}
	if sel := env.Get("label_selector", ""); sel != "" {
		q.Set("labelSelector", sel)
	}
	policies := map[string]int{} // namespace -> NetworkPolicy count
	var out []integration.Target
	for _, ns := range nss {
		prefix := "/apis/apps/v1"
		npPath := "/apis/networking.k8s.io/v1/networkpolicies"
		if ns != "" {
			prefix += "/namespaces/" + url.PathEscape(ns)
			npPath = "/apis/networking.k8s.io/v1/namespaces/" + url.PathEscape(ns) + "/networkpolicies"
		}
		var nps struct {
			Items []struct {
				Metadata struct{ Namespace string } `json:"metadata"`
			} `json:"items"`
		}
		if err := c.get(ctx, npPath, nil, &nps); err == nil {
			for _, np := range nps.Items {
				policies[np.Metadata.Namespace]++
			}
		}
		for _, kind := range []string{"deployments", "statefulsets"} {
			var list workloadList
			if err := c.get(ctx, prefix+"/"+kind, q, &list); err != nil {
				return nil, err
			}
			for i := range list.Items {
				if t, ok := classify(env.Rules, kind, &list.Items[i]); ok {
					out = append(out, t)
				}
			}
		}
	}
	for i := range out {
		ns, _ := out[i].Attributes["namespace"].(string)
		out[i].Attributes["network_policies"] = policies[ns]
		if policies[ns] == 0 {
			out[i].Findings = append(out[i].Findings, integration.Finding{
				Severity: integration.SevHigh, Rule: "k8s/no-network-policy", Title: "No NetworkPolicy in namespace " + ns,
				Detail: "Pods in this namespace have unrestricted egress, so a hijacked agent can send data anywhere.",
			})
		}
	}
	return out, nil
}

// classify decides whether a workload is an AI agent and records why, plus its static risks.
func classify(r *integration.Rules, kind string, w *workload) (integration.Target, bool) {
	md := w.Metadata
	where := md.Namespace + "/" + md.Name
	var signals []string
	var findings []integration.Finding
	if l, ok := r.HasAgentLabel(merge(md.Labels, w.Spec.Template.Metadata.Labels, md.Annotations)); ok {
		signals = append(signals, "label:"+l)
	}
	ps := &w.Spec.Template.Spec
	cts := slices.Concat(ps.Containers, ps.InitContainers) // never append into the decoded Containers array
	images := make([]string, 0, len(cts))
	for i := range cts {
		ct := &cts[i]
		images = append(images, ct.Image)
		if r.IsAgentImage(ct.Image) || r.IsAgentImage(ct.Name) {
			signals = append(signals, "image:"+ct.Image)
		}
		vals := map[string]string{}
		for _, e := range ct.Env {
			vals[e.Name] = e.Value // empty when it comes from valueFrom (a secret or config reference)
		}
		s, f := r.EnvSignals(where+"/"+ct.Name, vals)
		signals, findings = append(signals, s...), append(findings, f...)
		for _, ef := range ct.EnvFrom {
			if ef.SecretRef != nil && r.IsLLMEnv(ef.SecretRef.Name) {
				signals = append(signals, "llm-secret:"+ef.SecretRef.Name)
			}
		}
		if sc := ct.SecurityContext; sc != nil && sc.Privileged != nil && *sc.Privileged {
			findings = append(findings, integration.Finding{Severity: integration.SevCritical, Rule: "k8s/privileged", Title: "Privileged container " + ct.Name,
				Detail: "A hijacked agent in a privileged container can take over the node."})
		}
		if !nonRoot(ps, ct) {
			findings = append(findings, integration.Finding{Severity: integration.SevMedium, Rule: "k8s/may-run-as-root", Title: "Container " + ct.Name + " may run as root",
				Detail: "Set securityContext.runAsNonRoot: true."})
		}
	}
	if len(signals) == 0 {
		return integration.Target{}, false
	}
	if ps.AutomountServiceAccountToken == nil || *ps.AutomountServiceAccountToken {
		findings = append(findings, integration.Finding{Severity: integration.SevMedium, Rule: "k8s/sa-token-mounted", Title: "Service account token is mounted",
			Detail: "The agent can call the Kubernetes API as " + orDefault(ps.ServiceAccountName, "default") + ". Disable automountServiceAccountToken unless it is needed."})
	}
	if ps.HostNetwork {
		findings = append(findings, integration.Finding{Severity: integration.SevHigh, Rule: "k8s/host-network", Title: "Uses the host network",
			Detail: "NetworkPolicies do not apply to hostNetwork pods."})
	}
	k := strings.TrimSuffix(kind, "s")
	return integration.Target{
		Kind: "k8s-" + k, Name: where, Ref: k + "/" + where,
		Attributes: map[string]any{"namespace": md.Namespace, "workload": md.Name, "kind": k, "images": images, "service_account": orDefault(ps.ServiceAccountName, "default")},
		Signals:    dedupe(signals), Findings: findings,
	}, true
}

func nonRoot(ps *podSpec, ct *container) bool {
	if ct.SecurityContext != nil && ct.SecurityContext.RunAsNonRoot != nil {
		return *ct.SecurityContext.RunAsNonRoot
	}
	return ps.SecurityContext != nil && ps.SecurityContext.RunAsNonRoot != nil && *ps.SecurityContext.RunAsNonRoot
}

func merge(ms ...map[string]string) map[string]string {
	out := map[string]string{}
	for _, m := range ms {
		for k, v := range m {
			out[k] = v
		}
	}
	return out
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
