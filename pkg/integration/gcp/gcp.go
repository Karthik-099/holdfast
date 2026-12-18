// Package gcp discovers AI agents on Google Cloud: Cloud Run services that hold LLM credentials or run
// agent/MCP images (and whether anyone on the internet may invoke them), and Vertex AI Agent Engine
// (reasoning engine) deployments. It uses the runner's Application Default Credentials (GKE Workload
// Identity, GCE metadata) or an optional service-account key.
package gcp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"

	"github.com/Karthik-099/holdfast/pkg/integration"
)

const scope = "https://www.googleapis.com/auth/cloud-platform"

// Provider is registered with real credentials. Tests inject Tokens and the base URLs.
type Provider struct {
	Tokens    oauth2.TokenSource
	RunBase   string // https://run.googleapis.com
	VertexURL string // https://{region}-aiplatform.googleapis.com
}

func init() { integration.Register(Provider{}) }

func (Provider) Spec() integration.Spec {
	return integration.Spec{
		Provider: "gcp", Name: "Google Cloud", Category: "Cloud",
		Description: "Finds Cloud Run services that hold LLM credentials or run agent/MCP images (flagging public invokers and literal keys) and Vertex AI Agent Engine deployments.",
		Discovers:   []string{"gcp-cloud-run-service", "gcp-vertex-agent-engine"},
		Permissions: "roles/run.viewer and roles/aiplatform.viewer on each project, granted to the runner's Workload Identity / service account or to the key below.",
		Fields: []integration.Field{
			{Key: "projects", Label: "Project IDs", Type: integration.Text, Required: true, Placeholder: "my-project, other-project"},
			{Key: "vertex_regions", Label: "Vertex AI regions", Type: integration.Text, Default: "us-central1", Help: "Comma-separated. Agent Engine is regional."},
			{Key: "credentials_json", Label: "Service-account key (JSON)", Type: integration.Secret, Help: "Leave empty to use Application Default Credentials (recommended)."},
		},
	}
}

type client struct {
	http            *http.Client
	runBase, vertex string
}

func (p Provider) newClient(ctx context.Context, env integration.Env) (*client, error) {
	ts := p.Tokens
	if ts == nil {
		var creds *google.Credentials
		var err error
		if js := env.Get("credentials_json", ""); js != "" {
			creds, err = google.CredentialsFromJSONWithType(ctx, []byte(js), google.ServiceAccount, scope)
		} else {
			creds, err = google.FindDefaultCredentials(ctx, scope)
		}
		if err != nil {
			return nil, fmt.Errorf("google credentials: %w", err)
		}
		ts = creds.TokenSource
	}
	c := &client{http: oauth2.NewClient(ctx, ts), runBase: p.RunBase, vertex: p.VertexURL}
	if c.runBase == "" {
		c.runBase = "https://run.googleapis.com"
	}
	if c.vertex == "" {
		c.vertex = "https://{region}-aiplatform.googleapis.com"
	}
	return c, nil
}

func (c *client) do(ctx context.Context, method, u string, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, u, nil)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s %s: %s: %s", method, u, resp.Status, strings.TrimSpace(string(body[:min(len(body), 300)])))
	}
	return json.Unmarshal(body, out)
}

type service struct {
	Name     string `json:"name"`
	URI      string `json:"uri"`
	Ingress  string `json:"ingress"`
	Template struct {
		ServiceAccount string `json:"serviceAccount"`
		Containers     []struct {
			Name  string `json:"name"`
			Image string `json:"image"`
			Env   []struct {
				Name        string          `json:"name"`
				Value       string          `json:"value"`
				ValueSource json.RawMessage `json:"valueSource"`
			} `json:"env"`
		} `json:"containers"`
	} `json:"template"`
}

func (c *client) services(ctx context.Context, project string) ([]service, error) {
	var all []service
	page := ""
	for {
		var out struct {
			Services      []service `json:"services"`
			NextPageToken string    `json:"nextPageToken"`
		}
		u := fmt.Sprintf("%s/v2/projects/%s/locations/-/services?pageSize=200&pageToken=%s", c.runBase, url.PathEscape(project), url.QueryEscape(page))
		if err := c.do(ctx, http.MethodGet, u, &out); err != nil {
			return nil, err
		}
		all = append(all, out.Services...)
		if page = out.NextPageToken; page == "" {
			return all, nil
		}
	}
}

func (c *client) publicInvoker(ctx context.Context, name string) bool {
	var pol struct {
		Bindings []struct {
			Role    string   `json:"role"`
			Members []string `json:"members"`
		} `json:"bindings"`
	}
	if c.do(ctx, http.MethodGet, c.runBase+"/v2/"+name+":getIamPolicy", &pol) != nil {
		return false // unknown is not reported as public
	}
	for _, b := range pol.Bindings {
		if b.Role == "roles/run.invoker" && (slices.Contains(b.Members, "allUsers") || slices.Contains(b.Members, "allAuthenticatedUsers")) {
			return true
		}
	}
	return false
}

func serviceTarget(ctx context.Context, c *client, project string, s *service, r *integration.Rules) (integration.Target, bool) {
	var signals []string
	images := make([]string, 0, len(s.Template.Containers))
	var findings []integration.Finding
	short := s.Name[strings.LastIndexByte(s.Name, '/')+1:]
	for _, ct := range s.Template.Containers {
		images = append(images, ct.Image)
		if r.IsAgentImage(ct.Image) || r.IsAgentImage(ct.Name) {
			signals = append(signals, "image:"+ct.Image)
		}
		vals := map[string]string{}
		for _, e := range ct.Env {
			vals[e.Name] = e.Value // Secret Manager references carry valueSource and no literal value
		}
		sg, f := r.EnvSignals("Cloud Run service "+short, vals)
		signals, findings = append(signals, sg...), append(findings, f...)
	}
	if len(signals) == 0 {
		return integration.Target{}, false
	}
	attrs := map[string]any{"project": project, "uri": s.URI, "ingress": s.Ingress, "images": images, "service_account": s.Template.ServiceAccount}
	if c.publicInvoker(ctx, s.Name) {
		attrs["public_invoker"] = true
		sev := integration.SevHigh
		if s.Ingress != "" && s.Ingress != "INGRESS_TRAFFIC_ALL" {
			sev = integration.SevMedium // still callable by anyone who reaches the internal/LB path
		}
		findings = append(findings, integration.Finding{Severity: sev, Rule: "gcp/cloudrun-public-invoker",
			Title: "Agent callable by anyone (allUsers has run.invoker)", Detail: s.URI})
	}
	if s.Template.ServiceAccount == "" || strings.HasSuffix(s.Template.ServiceAccount, "-compute@developer.gserviceaccount.com") {
		findings = append(findings, integration.Finding{Severity: integration.SevMedium, Rule: "gcp/cloudrun-default-sa",
			Title: "Runs as the default compute service account", Detail: "The default account usually holds project-wide Editor; give the agent its own least-privilege identity."})
	}
	return integration.Target{Kind: "gcp-cloud-run-service", Name: short, Ref: s.Name, Signals: signals, Findings: findings, Attributes: attrs}, true
}

type engine struct {
	Name        string `json:"name"`
	DisplayName string `json:"displayName"`
	Spec        struct {
		AgentFramework string `json:"agentFramework"`
		ServiceAccount string `json:"serviceAccount"`
	} `json:"spec"`
}

func (c *client) engines(ctx context.Context, project, region string) ([]engine, error) {
	var out struct {
		ReasoningEngines []engine `json:"reasoningEngines"`
	}
	base := strings.ReplaceAll(c.vertex, "{region}", region)
	err := c.do(ctx, http.MethodGet, fmt.Sprintf("%s/v1/projects/%s/locations/%s/reasoningEngines?pageSize=100", base, url.PathEscape(project), url.PathEscape(region)), &out)
	return out.ReasoningEngines, err
}

func (p Provider) Test(ctx context.Context, env integration.Env) (integration.TestResult, error) {
	c, err := p.newClient(ctx, env)
	if err != nil {
		return integration.TestResult{Message: err.Error()}, nil
	}
	counts := map[string]int{}
	for _, proj := range env.List("projects") {
		s, err := c.services(ctx, proj)
		if err != nil {
			return integration.TestResult{Message: "Cloud Run in " + proj + ": " + err.Error()}, nil
		}
		counts[proj] = len(s)
	}
	return integration.TestResult{OK: true, Message: fmt.Sprintf("Read Cloud Run in %d project(s)", len(counts)), Details: map[string]any{"services": counts}}, nil
}

func (p Provider) Discover(ctx context.Context, env integration.Env) ([]integration.Target, error) {
	c, err := p.newClient(ctx, env)
	if err != nil {
		return nil, err
	}
	var out []integration.Target
	for _, proj := range env.List("projects") {
		svcs, err := c.services(ctx, proj)
		if err != nil {
			return nil, err
		}
		for i := range svcs {
			if t, ok := serviceTarget(ctx, c, proj, &svcs[i], env.Rules); ok {
				out = append(out, t)
			}
		}
		for _, region := range strings.Split(env.Get("vertex_regions", "us-central1"), ",") {
			region = strings.TrimSpace(region)
			engs, err := c.engines(ctx, proj, region)
			if err != nil {
				return nil, err
			}
			for _, e := range engs {
				t := integration.Target{Kind: "gcp-vertex-agent-engine", Name: e.DisplayName, Ref: e.Name, Signals: []string{"managed-agent:vertex-agent-engine"},
					Attributes: map[string]any{"project": proj, "region": region, "framework": e.Spec.AgentFramework, "service_account": e.Spec.ServiceAccount}}
				if sa := e.Spec.ServiceAccount; sa == "" || strings.HasSuffix(sa, "-compute@developer.gserviceaccount.com") {
					who := "the default Vertex AI Reasoning Engine service agent"
					if sa != "" {
						who = "the default compute service account"
					}
					t.Findings = append(t.Findings, integration.Finding{Severity: integration.SevHigh, Rule: "gcp/agent-engine-default-identity",
						Title: "Agent Engine runs as " + who,
						Detail: "A tool call that reaches the metadata server gets this identity's token, and its default grants reach the project's Cloud Storage and more (Unit 42 \"Double Agents\", 2026). " +
							"Deploy with a dedicated, least-privilege service account (Bring Your Own Service Account), as Google now recommends."})
				}
				out = append(out, t)
			}
		}
	}
	return out, nil
}
