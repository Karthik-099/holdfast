package azure

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"

	"github.com/Karthik-099/holdfast/pkg/integration"
	"github.com/Karthik-099/holdfast/pkg/netguard"
)

// Foundry lists the agents of an Azure AI Foundry project through the Foundry Agents REST API, read-only. Tests
// inject Credential and HTTP.
type Foundry struct {
	Credential azcore.TokenCredential
	HTTP       *http.Client
}

// foundryHosts are the only hosts an Entra token for ai.azure.com is sent to; tests add the fake's.
var foundryHosts = []string{".services.ai.azure.com", ".services.ai.azure.us", ".services.ai.azure.cn"}

const foundryPages = 20 // 100 agents a page

func init() { integration.Register(Foundry{}) }

func (Foundry) Spec() integration.Spec {
	return integration.Spec{
		Provider: "azure-foundry", Name: "Azure AI Foundry agents", Category: "AI platform",
		Description: "Lists the agents of an Azure AI Foundry project with their model, tools (functions, OpenAPI, code interpreter, Bing grounding, ...) and the data they read (vector stores, Azure AI Search indexes, files).",
		Discovers:   []string{"azure-foundry-agent"},
		Permissions: "Azure AI User (or any role with agents read) on the Foundry project, granted to the runner's managed / workload identity or to the service principal below. Read-only: Holdfast only lists agents.",
		Fields: []integration.Field{
			{Key: "endpoint", Label: "Project endpoint", Type: integration.Text, Required: true, Placeholder: "https://acme-ai.services.ai.azure.com/api/projects/support",
				Help: "Foundry portal → project → Overview → Endpoint."},
			{Key: "tenant_id", Label: "Tenant ID", Type: integration.Text, Help: "Only with a service principal; leave empty to use the runner's managed / workload identity."},
			{Key: "client_id", Label: "Client ID", Type: integration.Text},
			{Key: "client_secret", Label: "Client secret", Type: integration.Secret},
			{Key: "api_version", Label: "API version", Type: integration.Text, Default: "2025-05-01"},
		},
	}
}

type foundryTool struct {
	Type     string `json:"type"`
	Function struct {
		Name string `json:"name"`
	} `json:"function"`
	OpenAPI struct {
		Name string `json:"name"`
	} `json:"openapi"`
}

type foundryAgent struct {
	ID            string        `json:"id"`
	Name          string        `json:"name"`
	Model         string        `json:"model"`
	Tools         []foundryTool `json:"tools"`
	ToolResources struct {
		FileSearch struct {
			VectorStoreIDs []string `json:"vector_store_ids"`
		} `json:"file_search"`
		CodeInterpreter struct {
			FileIDs []string `json:"file_ids"`
		} `json:"code_interpreter"`
		AzureAISearch struct {
			Indexes []struct {
				IndexConnectionID string `json:"index_connection_id"`
				IndexName         string `json:"index_name"`
			} `json:"indexes"`
		} `json:"azure_ai_search"`
	} `json:"tool_resources"`
}

func (f Foundry) agents(ctx context.Context, env integration.Env, limit int) ([]foundryAgent, error) {
	base, err := integration.BaseURL(env.Get("endpoint", ""), "")
	if err != nil {
		return nil, fmt.Errorf("endpoint: %w", err)
	}
	u, _ := url.Parse(base)
	ok := false
	for _, h := range foundryHosts {
		ok = ok || strings.HasSuffix(u.Hostname(), h)
	}
	if !ok {
		return nil, fmt.Errorf("endpoint must be an Azure AI Foundry project endpoint (*%s)", foundryHosts[0])
	}
	cred, err := credential(f.Credential, env)
	if err != nil {
		return nil, err
	}
	hc := f.HTTP
	if hc == nil {
		hc = netguard.Client(30 * time.Second)
	}
	var out []foundryAgent
	after := ""
	for range foundryPages {
		tok, err := cred.GetToken(ctx, policy.TokenRequestOptions{Scopes: []string{"https://ai.azure.com/.default"}})
		if err != nil {
			return nil, fmt.Errorf("azure token: %w", err)
		}
		q := url.Values{"api-version": {env.Get("api_version", "2025-05-01")}, "limit": {strconv.Itoa(limit)}}
		if after != "" {
			q.Set("after", after)
		}
		var page struct {
			Data    []foundryAgent `json:"data"`
			HasMore bool           `json:"has_more"`
			LastID  string         `json:"last_id"`
		}
		if err := integration.FetchJSON(ctx, hc, http.MethodGet, base+"/assistants?"+q.Encode(), map[string]string{"Authorization": "Bearer " + tok.Token}, nil, &page); err != nil {
			return nil, fmt.Errorf("foundry: %w", err)
		}
		out = append(out, page.Data...)
		if !page.HasMore || page.LastID == "" || limit == 1 {
			return out, nil
		}
		after = page.LastID
	}
	return out, nil // shortcut: stops after foundryPages pages (2000 agents); raise it if a project ever holds more
}

func (f Foundry) Test(ctx context.Context, env integration.Env) (integration.TestResult, error) {
	if _, err := f.agents(ctx, env, 1); err != nil {
		return integration.TestResult{Message: err.Error()}, nil
	}
	return integration.TestResult{OK: true, Message: "The Foundry project's agents are readable."}, nil
}

func (f Foundry) Discover(ctx context.Context, env integration.Env) ([]integration.Target, error) {
	list, err := f.agents(ctx, env, 100)
	if err != nil {
		return nil, err
	}
	endpoint := strings.TrimRight(env.Get("endpoint", ""), "/")
	out := make([]integration.Target, 0, len(list))
	for _, a := range list {
		var tools []map[string]string
		for _, t := range a.Tools {
			name := t.Type
			switch {
			case t.Type == "function" && t.Function.Name != "":
				name = t.Function.Name
			case t.Type == "openapi" && t.OpenAPI.Name != "":
				name = t.OpenAPI.Name
			}
			tools = append(tools, map[string]string{"name": name, "type": t.Type})
		}
		var data []string
		for _, v := range a.ToolResources.FileSearch.VectorStoreIDs {
			data = append(data, "vector-store:"+v)
		}
		for _, ix := range a.ToolResources.AzureAISearch.Indexes {
			data = append(data, "ai-search:"+ix.IndexName)
		}
		if n := len(a.ToolResources.CodeInterpreter.FileIDs); n > 0 {
			data = append(data, fmt.Sprintf("files:%d", n))
		}
		name := a.Name
		if name == "" {
			name = a.ID
		}
		out = append(out, integration.Target{Kind: "azure-foundry-agent", Name: name, Ref: endpoint + "/assistants/" + a.ID,
			Signals:    []string{"ai-platform:azure-foundry"},
			Attributes: map[string]any{"agent_id": a.ID, "model": a.Model, "tools": tools, "data_sources": data, "endpoint": endpoint}})
	}
	return out, nil
}
