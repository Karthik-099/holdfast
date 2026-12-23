// Package azure discovers AI agents in Azure subscriptions: Azure OpenAI / AI Services accounts and
// Container Apps that hold LLM credentials or run agent/MCP images. It authenticates with the runner's
// workload or managed identity (DefaultAzureCredential), or with an optional service principal.
package azure

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"

	"github.com/Karthik-099/holdfast/pkg/integration"
)

const (
	defaultARM          = "https://management.azure.com"
	subscriptionAPI     = "2022-12-01"
	containerAppsAPI    = "2024-03-01"
	cognitiveServiceAPI = "2023-05-01"
)

// Provider is registered with real credentials. Tests inject Credential.
type Provider struct {
	Credential azcore.TokenCredential
	HTTP       *http.Client
}

func init() { integration.Register(Provider{}) }

func (Provider) Spec() integration.Spec {
	return integration.Spec{
		Provider: "azure", Name: "Microsoft Azure", Category: "Cloud",
		Description: "Finds Azure OpenAI / AI Services accounts (public network access, key auth) and Container Apps that hold LLM credentials or run agent/MCP images.",
		Discovers:   []string{"azure-openai-account", "azure-container-app"},
		Permissions: "Reader role on each subscription, granted to the runner's managed / workload identity or to the service principal below.",
		Fields: []integration.Field{
			{Key: "subscriptions", Label: "Subscription IDs", Type: integration.Text, Required: true, Placeholder: "00000000-0000-0000-0000-000000000000"},
			{Key: "tenant_id", Label: "Tenant ID", Type: integration.Text, Help: "Only with a service principal; leave empty to use the runner's managed / workload identity."},
			{Key: "client_id", Label: "Client ID", Type: integration.Text},
			{Key: "client_secret", Label: "Client secret", Type: integration.Secret},
			{Key: "arm_endpoint", Label: "Resource Manager endpoint", Type: integration.Text, Default: defaultARM, Help: "Change only for sovereign clouds."},
		},
	}
}

type client struct {
	base string
	cred azcore.TokenCredential
	http *http.Client
}

func (p Provider) newClient(env integration.Env) (*client, error) {
	base := strings.TrimRight(env.Get("arm_endpoint", defaultARM), "/")
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" {
		return nil, errors.New("arm_endpoint must be an https URL")
	}
	cred, err := credential(p.Credential, env)
	if err != nil {
		return nil, err
	}
	hc := p.HTTP
	if hc == nil {
		hc = &http.Client{} // bounded by the task context
	}
	return &client{base: base, cred: cred, http: hc}, nil
}

// credential is the injected one (tests), the optional service principal, or the runner's managed / workload identity.
func credential(injected azcore.TokenCredential, env integration.Env) (azcore.TokenCredential, error) {
	if injected != nil {
		return injected, nil
	}
	var cred azcore.TokenCredential
	var err error
	tenant, id, secret := env.Get("tenant_id", ""), env.Get("client_id", ""), env.Get("client_secret", "")
	switch {
	case tenant != "" && id != "" && secret != "":
		cred, err = azidentity.NewClientSecretCredential(tenant, id, secret, nil)
	case tenant != "" || id != "" || secret != "":
		return nil, errors.New("a service principal needs tenant_id, client_id and client_secret together")
	default:
		cred, err = azidentity.NewDefaultAzureCredential(nil)
	}
	if err != nil {
		return nil, fmt.Errorf("azure credentials: %w", err)
	}
	return cred, nil
}

// get fetches an ARM URL (path or absolute nextLink) into out.
func (c *client) get(ctx context.Context, pathOrURL string, out any) error {
	tok, err := c.cred.GetToken(ctx, policy.TokenRequestOptions{Scopes: []string{c.base + "/.default"}})
	if err != nil {
		return fmt.Errorf("azure token: %w", err)
	}
	u := pathOrURL
	if !strings.HasPrefix(u, "http") {
		u = c.base + pathOrURL
	} else if !strings.HasPrefix(u, c.base+"/") {
		return fmt.Errorf("refusing nextLink outside %s", c.base) // never send the token elsewhere
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok.Token)
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error struct{ Code, Message string } `json:"error"`
		}
		_ = json.Unmarshal(body, &e)
		return fmt.Errorf("ARM %s: %d %s %s", req.URL.Path, resp.StatusCode, e.Error.Code, e.Error.Message)
	}
	return json.Unmarshal(body, out)
}

// list follows nextLink pages, decoding each item with fn.
func list[T any](ctx context.Context, c *client, path string, fn func(T)) error {
	for path != "" {
		var page struct {
			Value    []T    `json:"value"`
			NextLink string `json:"nextLink"`
		}
		if err := c.get(ctx, path, &page); err != nil {
			return err
		}
		for _, v := range page.Value {
			fn(v)
		}
		path = page.NextLink
	}
	return nil
}

func (p Provider) Test(ctx context.Context, env integration.Env) (integration.TestResult, error) {
	c, err := p.newClient(env)
	if err != nil {
		return integration.TestResult{Message: err.Error()}, nil
	}
	var names []string
	for _, sub := range env.List("subscriptions") {
		var s struct {
			DisplayName string `json:"displayName"`
			State       string `json:"state"`
		}
		if err := c.get(ctx, "/subscriptions/"+url.PathEscape(sub)+"?api-version="+subscriptionAPI, &s); err != nil {
			return integration.TestResult{Message: fmt.Sprintf("subscription %s: %v", sub, err)}, nil
		}
		names = append(names, fmt.Sprintf("%s (%s)", s.DisplayName, s.State))
	}
	if len(names) == 0 {
		return integration.TestResult{Message: "at least one subscription is required"}, nil
	}
	return integration.TestResult{OK: true, Message: "Reader access to " + strings.Join(names, ", "), Details: map[string]any{"subscriptions": names}}, nil
}

type cogAccount struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Kind       string `json:"kind"`
	Location   string `json:"location"`
	Properties struct {
		Endpoint            string `json:"endpoint"`
		PublicNetworkAccess string `json:"publicNetworkAccess"`
		DisableLocalAuth    bool   `json:"disableLocalAuth"`
		NetworkACLs         *struct {
			DefaultAction string `json:"defaultAction"`
		} `json:"networkAcls"`
	} `json:"properties"`
}

type containerApp struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Location   string `json:"location"`
	Properties struct {
		Configuration struct {
			Ingress *struct {
				External bool   `json:"external"`
				FQDN     string `json:"fqdn"`
			} `json:"ingress"`
		} `json:"configuration"`
		Template struct {
			Containers []struct {
				Name  string `json:"name"`
				Image string `json:"image"`
				Env   []struct {
					Name      string `json:"name"`
					Value     string `json:"value"`
					SecretRef string `json:"secretRef"`
				} `json:"env"`
			} `json:"containers"`
		} `json:"template"`
	} `json:"properties"`
}

// AI account kinds that serve models; other Cognitive Services kinds (e.g. Face) are not agents.
var aiKinds = map[string]bool{"OpenAI": true, "AIServices": true}

func (p Provider) Discover(ctx context.Context, env integration.Env) ([]integration.Target, error) {
	c, err := p.newClient(env)
	if err != nil {
		return nil, err
	}
	var out []integration.Target
	for _, sub := range env.List("subscriptions") {
		prefix := "/subscriptions/" + url.PathEscape(sub)
		err := list(ctx, c, prefix+"/providers/Microsoft.CognitiveServices/accounts?api-version="+cognitiveServiceAPI, func(a cogAccount) {
			if !aiKinds[a.Kind] {
				return
			}
			out = append(out, accountTarget(sub, &a))
		})
		if err != nil {
			return nil, err
		}
		err = list(ctx, c, prefix+"/providers/Microsoft.App/containerApps?api-version="+containerAppsAPI, func(a containerApp) {
			if t, ok := appTarget(sub, &a, env.Rules); ok {
				out = append(out, t)
			}
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

func accountTarget(sub string, a *cogAccount) integration.Target {
	t := integration.Target{
		Kind: "azure-openai-account", Name: a.Name, Ref: a.ID, Signals: []string{"managed-model:" + a.Kind},
		Attributes: map[string]any{"subscription": sub, "location": a.Location, "kind": a.Kind, "endpoint": a.Properties.Endpoint,
			"public_network_access": a.Properties.PublicNetworkAccess, "local_auth_disabled": a.Properties.DisableLocalAuth},
	}
	open := a.Properties.PublicNetworkAccess != "Disabled" && (a.Properties.NetworkACLs == nil || a.Properties.NetworkACLs.DefaultAction != "Deny")
	if open {
		t.Findings = append(t.Findings, integration.Finding{Severity: integration.SevMedium, Rule: "azure/openai-public-network",
			Title: "Model endpoint reachable from the internet", Detail: "Public network access is enabled with no deny-by-default network ACL."})
	}
	if !a.Properties.DisableLocalAuth {
		t.Findings = append(t.Findings, integration.Finding{Severity: integration.SevMedium, Rule: "azure/openai-key-auth",
			Title: "API-key authentication enabled", Detail: "Static keys can leak via agent prompts or environment; prefer Entra ID (disableLocalAuth=true)."})
	}
	return t
}

func appTarget(sub string, a *containerApp, r *integration.Rules) (integration.Target, bool) {
	var signals []string
	images := make([]string, 0, len(a.Properties.Template.Containers))
	var findings []integration.Finding
	for _, ct := range a.Properties.Template.Containers {
		images = append(images, ct.Image)
		if r.IsAgentImage(ct.Image) || r.IsAgentImage(ct.Name) {
			signals = append(signals, "image:"+ct.Image)
		}
		vals := map[string]string{}
		for _, e := range ct.Env {
			vals[e.Name] = e.Value // secretRef entries keep an empty value: a reference, not a literal
		}
		s, f := r.EnvSignals("container app "+a.Name+"/"+ct.Name, vals)
		signals, findings = append(signals, s...), append(findings, f...)
	}
	if len(signals) == 0 {
		return integration.Target{}, false
	}
	attrs := map[string]any{"subscription": sub, "location": a.Location, "images": images}
	if in := a.Properties.Configuration.Ingress; in != nil {
		attrs["fqdn"], attrs["external_ingress"] = in.FQDN, in.External
		if in.External {
			findings = append(findings, integration.Finding{Severity: integration.SevLow, Rule: "azure/containerapp-external-ingress",
				Title: "Agent exposed via external ingress", Detail: in.FQDN})
		}
	}
	return integration.Target{Kind: "azure-container-app", Name: a.Name, Ref: a.ID, Signals: signals, Findings: findings, Attributes: attrs}, true
}
