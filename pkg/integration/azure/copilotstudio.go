package azure

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"

	"github.com/Karthik-099/holdfast/pkg/integration"
	"github.com/Karthik-099/holdfast/pkg/netguard"
)

// CopilotStudio lists the Copilot Studio agents of a Power Platform environment from its Dataverse bot table,
// read-only. Tests inject Credential and HTTP.
type CopilotStudio struct {
	Credential azcore.TokenCredential
	HTTP       *http.Client
}

// dataverseHosts are the only hosts an Entra token for Dataverse is sent to; tests add the fake's.
// shortcut: commercial and US government clouds; add sovereign suffixes if a customer needs one.
var dataverseHosts = []string{".dynamics.com", ".microsoftdynamics.us", ".appsplatform.us"}

const dataversePages = 20 // 5000 rows a page

func init() { integration.Register(CopilotStudio{}) }

func (CopilotStudio) Spec() integration.Spec {
	return integration.Spec{
		Provider: "copilot-studio", Name: "Microsoft Copilot Studio agents", Category: "AI platform",
		Description: "Lists the Copilot Studio agents of a Power Platform environment from its Dataverse bot table, so each one can be set up as a copilot-studio agent and attacked over Direct Line.",
		Discovers:   []string{"copilot-studio-agent"},
		Permissions: "A Dataverse application user for the runner's managed / workload identity or the service principal below, with a security role that has organization-level Read on the Copilot (bot) table only. Read-only.",
		Fields: []integration.Field{
			{Key: "environment_url", Label: "Environment URL", Type: integration.Text, Required: true, Placeholder: "https://acme.crm.dynamics.com", Help: "Power Platform admin center → environment → Environment URL."},
			{Key: "tenant_id", Label: "Tenant ID", Type: integration.Text, Help: "Only with a service principal; leave empty to use the runner's managed / workload identity."},
			{Key: "client_id", Label: "Client ID", Type: integration.Text},
			{Key: "client_secret", Label: "Client secret", Type: integration.Secret},
		},
	}
}

type bot struct {
	ID         string `json:"botid"`
	Name       string `json:"name"`
	SchemaName string `json:"schemaname"`
	State      int    `json:"statecode"`
}

func (c CopilotStudio) bots(ctx context.Context, env integration.Env, top int) (string, []bot, error) {
	base, err := integration.BaseURL(env.Get("environment_url", ""), "")
	if err != nil {
		return "", nil, fmt.Errorf("environment_url: %w", err)
	}
	u, _ := url.Parse(base)
	if u.Path != "" || !slices.ContainsFunc(dataverseHosts, func(h string) bool { return strings.HasSuffix(u.Hostname(), h) }) {
		return "", nil, errors.New("environment_url must be a Dataverse environment URL, like https://acme.crm.dynamics.com")
	}
	cred, err := credential(c.Credential, env)
	if err != nil {
		return "", nil, err
	}
	hc := c.HTTP
	if hc == nil {
		hc = netguard.Client(30 * time.Second)
	}
	tok, err := cred.GetToken(ctx, policy.TokenRequestOptions{Scopes: []string{base + "/.default"}})
	if err != nil {
		return "", nil, fmt.Errorf("azure token: %w", err)
	}
	hdr := map[string]string{"Authorization": "Bearer " + tok.Token, "OData-MaxVersion": "4.0", "OData-Version": "4.0", "Prefer": fmt.Sprintf("odata.maxpagesize=%d", top)}
	next := base + "/api/data/v9.2/bots?$select=botid,name,schemaname,statecode"
	var out []bot
	for range dataversePages {
		var page struct {
			Value    []bot  `json:"value"`
			NextLink string `json:"@odata.nextLink"`
		}
		if err := integration.FetchJSON(ctx, hc, http.MethodGet, next, hdr, nil, &page); err != nil {
			return "", nil, fmt.Errorf("dataverse: %w", err)
		}
		out = append(out, page.Value...)
		if page.NextLink == "" || top == 1 {
			return base, out, nil
		}
		if !strings.HasPrefix(page.NextLink, base+"/") {
			return "", nil, fmt.Errorf("dataverse: refusing a next link outside %s", base) // never send the token elsewhere
		}
		next = page.NextLink
	}
	return base, out, nil // shortcut: stops after dataversePages pages
}

func (c CopilotStudio) Test(ctx context.Context, env integration.Env) (integration.TestResult, error) {
	if _, _, err := c.bots(ctx, env, 1); err != nil {
		return integration.TestResult{Message: err.Error()}, nil
	}
	return integration.TestResult{OK: true, Message: "The environment's Copilot Studio agents are readable."}, nil
}

func (c CopilotStudio) Discover(ctx context.Context, env integration.Env) ([]integration.Target, error) {
	base, list, err := c.bots(ctx, env, 5000)
	if err != nil {
		return nil, err
	}
	out := make([]integration.Target, 0, len(list))
	for _, b := range list {
		name := b.Name
		if name == "" {
			name = b.SchemaName
		}
		state := "active"
		if b.State != 0 {
			state = "inactive"
		}
		out = append(out, integration.Target{Kind: "copilot-studio-agent", Name: name, Ref: base + "/bots/" + b.ID,
			Signals:    []string{"ai-platform:copilot-studio"},
			Attributes: map[string]any{"bot_id": b.ID, "schema_name": b.SchemaName, "state": state, "environment_url": base, "adapter": "copilot-studio"}})
	}
	return out, nil
}
