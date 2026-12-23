// Package langsmith infers AI agents from LangSmith tracing projects: each project is an agent, its tool runs are
// the tools it called and its LLM runs name the models. Read-only, with an API key.
package langsmith

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/Karthik-099/holdfast/pkg/integration"
	"github.com/Karthik-099/holdfast/pkg/netguard"
)

// Provider is registered with a guarded client; tests set HTTP.
type Provider struct{ HTTP *http.Client }

const (
	maxProjects = 100
	maxRunPages = 5 // 100 runs a page, per project
	maxNames    = 200
)

func init() { integration.Register(Provider{}) }

func (Provider) Spec() integration.Spec {
	return integration.Spec{
		Provider: "langsmith", Name: "LangSmith", Category: "AI platform",
		Description: "Reads LangSmith tracing projects to find the agents in production: each project with recent runs becomes an agent, with the tools it called (tool runs) and the models it used (LLM runs).",
		Discovers:   []string{"langsmith-agent"},
		Permissions: "A LangSmith API key (Settings → API keys); a service key scoped to the workspace is best. Projects and runs are read only.",
		Fields: []integration.Field{
			{Key: "api_url", Label: "API URL", Type: integration.Text, Default: "https://api.smith.langchain.com", Help: "https://eu.api.smith.langchain.com for the EU region, or your self-hosted API URL."},
			{Key: "api_key", Label: "API key", Type: integration.Secret, Required: true, Placeholder: "lsv2_…"},
			{Key: "days", Label: "Look back (days)", Type: integration.Number, Default: "7"},
		},
	}
}

type client struct {
	hc   *http.Client
	base string
	hdr  map[string]string
}

func (p Provider) client(env integration.Env) (*client, error) {
	base, err := integration.BaseURL(env.Get("api_url", ""), "https://api.smith.langchain.com")
	if err != nil {
		return nil, fmt.Errorf("api_url: %w", err)
	}
	hc := p.HTTP
	if hc == nil {
		hc = netguard.Client(30 * time.Second)
	}
	return &client{hc: hc, base: base, hdr: map[string]string{"X-API-Key": env.Get("api_key", "")}}, nil
}

type project struct{ ID, Name string }

func (c *client) projects(ctx context.Context, limit int) ([]project, error) {
	var out []project
	if err := integration.FetchJSON(ctx, c.hc, http.MethodGet, c.base+"/api/v1/sessions?limit="+strconv.Itoa(limit), c.hdr, nil, &out); err != nil {
		return nil, fmt.Errorf("langsmith: %w", err)
	}
	return out, nil // shortcut: the first maxProjects projects only; page with offset if a workspace has more
}

type run struct {
	Name    string `json:"name"`
	RunType string `json:"run_type"`
	Extra   struct {
		InvocationParams struct {
			Model     string `json:"model"`
			ModelName string `json:"model_name"`
		} `json:"invocation_params"`
		Metadata struct {
			LSModelName string `json:"ls_model_name"`
		} `json:"metadata"`
	} `json:"extra"`
}

func (c *client) runs(ctx context.Context, projectID, since string) ([]run, error) {
	var all []run
	cursor := ""
	for range maxRunPages {
		body := map[string]any{"session": []string{projectID}, "start_time": since, "limit": 100, "select": []string{"name", "run_type", "extra"}}
		if cursor != "" {
			body["cursor"] = cursor
		}
		var out struct {
			Runs    []run `json:"runs"`
			Cursors struct {
				Next string `json:"next"`
			} `json:"cursors"`
		}
		if err := integration.FetchJSON(ctx, c.hc, http.MethodPost, c.base+"/api/v1/runs/query", c.hdr, body, &out); err != nil {
			return nil, fmt.Errorf("langsmith: %w", err)
		}
		all = append(all, out.Runs...)
		if cursor = out.Cursors.Next; cursor == "" {
			break
		}
	}
	return all, nil
}

func (p Provider) Test(ctx context.Context, env integration.Env) (integration.TestResult, error) {
	c, err := p.client(env)
	if err == nil {
		_, err = c.projects(ctx, 1)
	}
	if err != nil {
		return integration.TestResult{Message: err.Error()}, nil
	}
	return integration.TestResult{OK: true, Message: "LangSmith accepted the key: projects are readable."}, nil
}

func add(list []string, v string) []string {
	if v == "" || len(list) >= maxNames || slices.Contains(list, v) {
		return list
	}
	return append(list, v)
}

func (p Provider) Discover(ctx context.Context, env integration.Env) ([]integration.Target, error) {
	c, err := p.client(env)
	if err != nil {
		return nil, err
	}
	days, _ := strconv.Atoi(env.Get("days", "7"))
	since := time.Now().UTC().AddDate(0, 0, -max(1, min(days, 90))).Format(time.RFC3339)
	projects, err := c.projects(ctx, maxProjects)
	if err != nil {
		return nil, err
	}
	var out []integration.Target
	for _, pr := range projects {
		runs, err := c.runs(ctx, pr.ID, since)
		if err != nil {
			return nil, err
		}
		if len(runs) == 0 {
			continue // no recent activity: not an agent in production
		}
		var tools, models []string
		for _, r := range runs {
			switch r.RunType {
			case "tool":
				tools = add(tools, r.Name)
			case "llm":
				m := r.Extra.Metadata.LSModelName
				if m == "" {
					m = r.Extra.InvocationParams.Model
				}
				if m == "" {
					m = r.Extra.InvocationParams.ModelName
				}
				models = add(models, m)
			}
		}
		slices.Sort(tools)
		slices.Sort(models)
		ts := make([]map[string]string, 0, len(tools))
		for _, t := range tools {
			ts = append(ts, map[string]string{"name": t})
		}
		out = append(out, integration.Target{Kind: "langsmith-agent", Name: pr.Name, Ref: c.base + "/projects/" + pr.ID, Signals: []string{"ai-platform:langsmith"},
			Attributes: map[string]any{"project_id": pr.ID, "tools": ts, "models": models, "runs": len(runs)}})
	}
	return out, nil
}
