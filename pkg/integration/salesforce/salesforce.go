// Package salesforce lists the Agentforce agents of a Salesforce org (BotDefinition records, through a SOQL query),
// read-only, with the same External Client App the agentforce adapter uses.
package salesforce

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/pkg/integration"
	"github.com/Karthik-099/holdfast/pkg/netguard"
)

// Provider is registered with a guarded client; tests set HTTP.
type Provider struct{ HTTP *http.Client }

// myDomainHosts are the only hosts the client secret and token are sent to; tests add the fake's.
var myDomainHosts = []string{".my.salesforce.com", ".my.salesforce.mil"}

const (
	apiVersion = "v62.0"
	maxPages   = 10 // 2000 records a page
)

func init() { integration.Register(Provider{}) }

func (Provider) Spec() integration.Spec {
	return integration.Spec{
		Provider: "agentforce", Name: "Salesforce Agentforce agents", Category: "AI platform",
		Description: "Lists the Agentforce agents of a Salesforce org (BotDefinition records), so each one can be set up as an agentforce agent and attacked through the Agent API.",
		Discovers:   []string{"agentforce-agent"},
		Permissions: "An External Client App with the client credentials flow and the api scope; its Run As user needs View Setup and Configuration to read BotDefinition. Read-only: Holdfast only runs one SOQL query.",
		Fields: []integration.Field{
			{Key: "my_domain", Label: "My Domain URL", Type: integration.Text, Required: true, Placeholder: "https://acme.my.salesforce.com"},
			{Key: "client_id", Label: "Consumer key", Type: integration.Text, Required: true},
			{Key: "client_secret", Label: "Consumer secret", Type: integration.Secret, Required: true},
		},
	}
}

type botDefinition struct {
	ID            string `json:"Id"`
	DeveloperName string `json:"DeveloperName"`
	MasterLabel   string `json:"MasterLabel"`
}

func (p Provider) agents(ctx context.Context, env integration.Env) (string, []botDefinition, error) {
	base, err := integration.BaseURL(env.Get("my_domain", ""), "")
	if err != nil {
		return "", nil, fmt.Errorf("my_domain: %w", err)
	}
	if u, _ := url.Parse(base); u.Path != "" || !slices.ContainsFunc(myDomainHosts, func(h string) bool { return strings.HasSuffix(u.Hostname(), h) }) {
		return "", nil, errors.New("my_domain must be your org's My Domain URL, like https://acme.my.salesforce.com")
	}
	hc := p.HTTP
	if hc == nil {
		hc = netguard.Client(30 * time.Second)
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {env.Get("client_id", "")}, "client_secret": {env.Get("client_secret", "")}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/services/oauth2/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := hc.Do(req)
	if err != nil {
		return "", nil, fmt.Errorf("salesforce token: %w", err)
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
	var tok struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
	}
	_ = json.Unmarshal(b, &tok)
	if resp.StatusCode != http.StatusOK || tok.AccessToken == "" {
		return "", nil, fmt.Errorf("salesforce token: %s %s", resp.Status, tok.Error)
	}
	hdr := map[string]string{"Authorization": "Bearer " + tok.AccessToken}
	next := "/services/data/" + apiVersion + "/query?q=" + url.QueryEscape("SELECT Id, DeveloperName, MasterLabel FROM BotDefinition ORDER BY MasterLabel")
	var out []botDefinition
	for range maxPages {
		var page struct {
			Records        []botDefinition `json:"records"`
			NextRecordsURL string          `json:"nextRecordsUrl"`
		}
		if err := integration.FetchJSON(ctx, hc, http.MethodGet, base+next, hdr, nil, &page); err != nil {
			return "", nil, fmt.Errorf("salesforce: %w", err)
		}
		out = append(out, page.Records...)
		if page.NextRecordsURL == "" {
			return base, out, nil
		}
		if !strings.HasPrefix(page.NextRecordsURL, "/services/data/") {
			return "", nil, errors.New("salesforce: unexpected nextRecordsUrl") // a relative path keeps the token in the org
		}
		next = page.NextRecordsURL
	}
	return base, out, nil // shortcut: stops after maxPages pages
}

func (p Provider) Test(ctx context.Context, env integration.Env) (integration.TestResult, error) {
	if _, _, err := p.agents(ctx, env); err != nil {
		return integration.TestResult{Message: err.Error()}, nil
	}
	return integration.TestResult{OK: true, Message: "Salesforce accepted the app: agent definitions are readable."}, nil
}

func (p Provider) Discover(ctx context.Context, env integration.Env) ([]integration.Target, error) {
	base, list, err := p.agents(ctx, env)
	if err != nil {
		return nil, err
	}
	out := make([]integration.Target, 0, len(list))
	for _, a := range list {
		name := a.MasterLabel
		if name == "" {
			name = a.DeveloperName
		}
		out = append(out, integration.Target{Kind: "agentforce-agent", Name: name, Ref: base + "/" + a.ID,
			Signals:    []string{"ai-platform:agentforce"},
			Attributes: map[string]any{"agent_id": a.ID, "developer_name": a.DeveloperName, "my_domain": base, "adapter": "agentforce"}})
	}
	return out, nil
}
