// Package langfuse infers AI agents from recent Langfuse traces: each trace name is an agent, its TOOL and SPAN
// observations are the tools it called and its GENERATION observations name the models. Read-only, through the
// public API with a project's public and secret key.
package langfuse

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/Karthik-099/holdfast/pkg/integration"
	"github.com/Karthik-099/holdfast/pkg/netguard"
)

// Provider is registered with a guarded client; tests set HTTP.
type Provider struct{ HTTP *http.Client }

const (
	maxPages = 10 // 100 items a page, for traces and for observations
	maxNames = 200
)

func init() { integration.Register(Provider{}) }

func (Provider) Spec() integration.Spec {
	return integration.Spec{
		Provider: "langfuse", Name: "Langfuse", Category: "AI platform",
		Description: "Reads recent Langfuse traces to find the agents in production: each trace name becomes an agent, with the tools it called (TOOL and SPAN observations) and the models it used (GENERATION observations).",
		Discovers:   []string{"langfuse-agent"},
		Permissions: "A project API key pair (Langfuse → project → Settings → API keys). The public API is read here only; nothing is written.",
		Fields: []integration.Field{
			{Key: "host", Label: "Host", Type: integration.Text, Default: "https://cloud.langfuse.com", Help: "https://us.cloud.langfuse.com for the US region, or your self-hosted URL."},
			{Key: "public_key", Label: "Public key", Type: integration.Text, Required: true, Placeholder: "pk-lf-…"},
			{Key: "secret_key", Label: "Secret key", Type: integration.Secret, Required: true, Placeholder: "sk-lf-…"},
			{Key: "days", Label: "Look back (days)", Type: integration.Number, Default: "7"},
		},
	}
}

type client struct {
	hc         *http.Client
	base, auth string
}

func (p Provider) client(env integration.Env) (*client, error) {
	base, err := integration.BaseURL(env.Get("host", ""), "https://cloud.langfuse.com")
	if err != nil {
		return nil, fmt.Errorf("host: %w", err)
	}
	hc := p.HTTP
	if hc == nil {
		hc = netguard.Client(30 * time.Second)
	}
	return &client{hc: hc, base: base, auth: "Basic " + base64.StdEncoding.EncodeToString([]byte(env.Get("public_key", "")+":"+env.Get("secret_key", "")))}, nil
}

// pages reads a paginated list ({"data": [...], "meta": {"totalPages": n}}).
func pages[T any](ctx context.Context, c *client, path string, q url.Values, limit int) ([]T, error) {
	var all []T
	for page := 1; page <= maxPages; page++ {
		q.Set("page", strconv.Itoa(page))
		q.Set("limit", strconv.Itoa(limit))
		var out struct {
			Data []T `json:"data"`
			Meta struct {
				TotalPages int `json:"totalPages"`
			} `json:"meta"`
		}
		if err := integration.FetchJSON(ctx, c.hc, http.MethodGet, c.base+path+"?"+q.Encode(), map[string]string{"Authorization": c.auth}, nil, &out); err != nil {
			return nil, fmt.Errorf("langfuse: %w", err)
		}
		all = append(all, out.Data...)
		if len(out.Data) == 0 || page >= out.Meta.TotalPages || limit == 1 {
			break
		}
	}
	return all, nil // shortcut: reads at most maxPages pages of the most recent items; agents seen only earlier are missed
}

func (p Provider) Test(ctx context.Context, env integration.Env) (integration.TestResult, error) {
	c, err := p.client(env)
	if err != nil {
		return integration.TestResult{Message: err.Error()}, nil
	}
	if _, err := pages[struct{}](ctx, c, "/api/public/traces", url.Values{}, 1); err != nil {
		return integration.TestResult{Message: err.Error()}, nil
	}
	return integration.TestResult{OK: true, Message: "Langfuse accepted the keys: traces are readable."}, nil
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
	traces, err := pages[struct{ ID, Name string }](ctx, c, "/api/public/traces", url.Values{"fromTimestamp": {since}}, 100)
	if err != nil {
		return nil, err
	}
	obs, err := pages[struct{ TraceID, Type, Name, Model string }](ctx, c, "/api/public/observations", url.Values{"fromStartTime": {since}}, 100)
	if err != nil {
		return nil, err
	}
	type agent struct {
		tools, models []string
		traces        int
	}
	byTrace, agents, order := map[string]string{}, map[string]*agent{}, []string{}
	for _, t := range traces {
		name := t.Name
		if name == "" {
			continue // unnamed traces cannot be told apart
		}
		if len(name) > 200 {
			name = name[:200]
		}
		byTrace[t.ID] = name
		if agents[name] == nil {
			agents[name] = &agent{}
			order = append(order, name)
		}
		agents[name].traces++
	}
	for _, o := range obs {
		a := agents[byTrace[o.TraceID]]
		if a == nil {
			continue
		}
		switch o.Type {
		case "TOOL", "SPAN":
			if o.Name != byTrace[o.TraceID] { // the root span repeats the agent name
				a.tools = add(a.tools, o.Name)
			}
		case "GENERATION":
			a.models = add(a.models, o.Model)
		}
	}
	slices.Sort(order)
	out := make([]integration.Target, 0, len(order))
	for _, name := range order {
		a := agents[name]
		tools := make([]map[string]string, 0, len(a.tools))
		for _, t := range a.tools {
			tools = append(tools, map[string]string{"name": t})
		}
		slices.Sort(a.models)
		out = append(out, integration.Target{Kind: "langfuse-agent", Name: name, Ref: c.base + "#" + name, Signals: []string{"ai-platform:langfuse"},
			Attributes: map[string]any{"tools": tools, "models": a.models, "traces": a.traces, "host": c.base}})
	}
	return out, nil
}
