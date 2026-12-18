// Package cloudflare discovers AI agents on a Cloudflare account: Workers with AI, Vectorize, Browser Rendering,
// AI Search or agent Durable Object bindings (Agents SDK agents and MCP servers), AI Gateway gateways, Vectorize
// indexes, AI Search instances and Cloudflare Tunnels. It checks whether Cloudflare Access sits in front of agent
// Workers and how gateways are configured. It reads configuration only, through a read-only API token; secret
// values are never requested (the API does not return them).
package cloudflare

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/pkg/integration"
	"github.com/Karthik-099/holdfast/pkg/netguard"
)

// Provider is registered with the public API. Tests set BaseURL to a fake.
type Provider struct {
	BaseURL string // https://api.cloudflare.com/client/v4
}

func init() { integration.Register(Provider{}) }

func (Provider) Spec() integration.Spec {
	return integration.Spec{
		Provider: "cloudflare", Name: "Cloudflare", Category: "Cloud",
		Description: "Finds Workers that run agents or MCP servers (AI, Vectorize, Browser Rendering, AI Search and agent Durable Object bindings), AI Gateway gateways, Vectorize indexes, AI Search instances and Tunnels. Flags agent Workers reachable without Cloudflare Access, workers.dev hosts that bypass Access on a custom domain, model provider keys bound to agent Workers (names only), and gateways with logging or authentication off.",
		Discovers:   []string{"cloudflare-agent-worker", "cloudflare-mcp-worker", "cloudflare-ai-gateway", "cloudflare-vectorize-index", "cloudflare-ai-search", "cloudflare-tunnel"},
		Permissions: "A read-only account API token: Workers Scripts Read, AI Gateway Read, Vectorize Read, AI Search Read, Access: Apps and Policies Read, Cloudflare Tunnel Read. Without Access read, Access checks are skipped.",
		Fields: []integration.Field{
			{Key: "account_id", Label: "Account ID", Type: integration.Text, Required: true, Placeholder: "0123456789abcdef0123456789abcdef"},
			{Key: "api_token", Label: "API token", Type: integration.Secret, Required: true, Help: "Read-only account token (see permissions). Stored encrypted."},
		},
	}
}

type client struct {
	http           *http.Client
	base, token, a string
}

func (p Provider) client(env integration.Env) *client {
	return &client{http: netguard.Client(30 * time.Second), base: strings.TrimRight(orDefault(p.BaseURL, "https://api.cloudflare.com/client/v4"), "/"),
		token: env.Get("api_token", ""), a: "/accounts/" + url.PathEscape(env.Get("account_id", ""))}
}

// get reads one v4 envelope ({"success","errors","result","result_info"}) into out.
func (c *client) get(ctx context.Context, path string, out any) (pages int, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+c.a+path, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	var env struct {
		Success bool `json:"success"`
		Errors  []struct {
			Message string `json:"message"`
		} `json:"errors"`
		Result     json.RawMessage `json:"result"`
		ResultInfo struct {
			TotalPages int `json:"total_pages"`
		} `json:"result_info"`
	}
	if json.Unmarshal(body, &env) != nil || resp.StatusCode != http.StatusOK || !env.Success {
		msg := resp.Status
		if len(env.Errors) > 0 {
			msg += ": " + env.Errors[0].Message
		}
		return 0, fmt.Errorf("cloudflare GET %s: %s", path, msg)
	}
	return env.ResultInfo.TotalPages, json.Unmarshal(env.Result, out)
}

// list follows page/per_page pagination (the V4PagePaginationArray endpoints).
func list[T any](ctx context.Context, c *client, path string) ([]T, error) {
	var all []T
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	for page := 1; ; page++ {
		var out []T
		total, err := c.get(ctx, fmt.Sprintf("%s%spage=%d&per_page=50", path, sep, page), &out)
		if err != nil {
			return nil, err
		}
		all = append(all, out...)
		if len(out) == 0 || page >= total {
			return all, nil
		}
	}
}

type script struct {
	ID  string `json:"id"`
	Tag string `json:"tag"`
}

type binding struct {
	Type      string `json:"type"`
	Name      string `json:"name"`
	Text      string `json:"text"`
	ClassName string `json:"class_name"`
	IndexName string `json:"index_name"`
}

type accessApp struct {
	Name         string   `json:"name"`
	Domain       string   `json:"domain"`
	SelfHosted   []string `json:"self_hosted_domains"`
	Destinations []struct {
		Type     string `json:"type"`
		URI      string `json:"uri"`
		WorkerID string `json:"worker_id"`
	} `json:"destinations"`
}

// covers reports whether an Access application protects a Worker by ID or one of its hostnames.
func (a *accessApp) covers(s script, host string) bool {
	for _, d := range a.Destinations {
		if d.Type == "all_workers" || (d.Type == "worker" && (d.WorkerID == s.ID || d.WorkerID == s.Tag)) || (d.Type == "public" && hostMatch(d.URI, host)) {
			return true
		}
	}
	return slices.ContainsFunc(append([]string{a.Domain}, a.SelfHosted...), func(d string) bool { return hostMatch(d, host) })
}

// hostMatch matches an Access domain ("mcp.acme.com/path", "*.acme.com") against a hostname.
func hostMatch(domain, host string) bool {
	d, _, _ := strings.Cut(strings.ToLower(domain), "/")
	if d == "" || host == "" {
		return false
	}
	if rest, ok := strings.CutPrefix(d, "*."); ok {
		return strings.HasSuffix(host, "."+rest)
	}
	return d == host
}

var (
	agentClass = regexp.MustCompile(`(?i)agent|chat|mcp|assistant|think`)
	mcpName    = regexp.MustCompile(`(?i)mcp`)
)

func (p Provider) Test(ctx context.Context, env integration.Env) (integration.TestResult, error) {
	c := p.client(env)
	var scripts []script
	if _, err := c.get(ctx, "/workers/scripts", &scripts); err != nil {
		return integration.TestResult{Message: err.Error()}, nil
	}
	details := map[string]any{"workers": len(scripts)}
	if _, err := list[accessApp](ctx, c, "/access/apps"); err != nil {
		details["access"] = "not readable; Access checks will be skipped"
	}
	return integration.TestResult{OK: true, Message: fmt.Sprintf("Read %d Worker(s)", len(scripts)), Details: details}, nil
}

func (p Provider) Discover(ctx context.Context, env integration.Env) ([]integration.Target, error) {
	c := p.client(env)
	var scripts []script
	if _, err := c.get(ctx, "/workers/scripts", &scripts); err != nil {
		return nil, err
	}
	var sub struct {
		Subdomain string `json:"subdomain"`
	}
	_, _ = c.get(ctx, "/workers/subdomain", &sub) // an account without workers.dev has none
	var domains []struct {
		Hostname string `json:"hostname"`
		Service  string `json:"service"`
	}
	if _, err := c.get(ctx, "/workers/domains", &domains); err != nil {
		return nil, err
	}
	apps, accessErr := list[accessApp](ctx, c, "/access/apps")

	var out []integration.Target
	for _, s := range scripts {
		var settings struct {
			Bindings []binding `json:"bindings"`
		}
		if _, err := c.get(ctx, "/workers/scripts/"+url.PathEscape(s.ID)+"/settings", &settings); err != nil {
			return nil, err
		}
		var hosts []string
		for _, d := range domains {
			if d.Service == s.ID {
				hosts = append(hosts, strings.ToLower(d.Hostname))
			}
		}
		var wd struct {
			Enabled bool `json:"enabled"`
		}
		workersDev := ""
		if _, err := c.get(ctx, "/workers/scripts/"+url.PathEscape(s.ID)+"/subdomain", &wd); err == nil && wd.Enabled && sub.Subdomain != "" {
			workersDev = strings.ToLower(s.ID + "." + sub.Subdomain + ".workers.dev")
		}
		var covered func(string) bool
		if accessErr == nil {
			covered = func(h string) bool {
				return slices.ContainsFunc(apps, func(a accessApp) bool { return a.covers(s, h) })
			}
		}
		if t, ok := workerTarget(s, settings.Bindings, hosts, workersDev, covered, env.Rules); ok {
			out = append(out, t)
		}
	}

	gws, err := list[gateway](ctx, c, "/ai-gateway/gateways")
	if err != nil {
		return nil, err
	}
	for i := range gws {
		out = append(out, gatewayTarget(&gws[i]))
	}

	var indexes []struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if _, err := c.get(ctx, "/vectorize/v2/indexes", &indexes); err != nil {
		return nil, err
	}
	for _, ix := range indexes {
		out = append(out, integration.Target{Kind: "cloudflare-vectorize-index", Name: ix.Name, Ref: "vectorize/" + ix.Name, Signals: []string{"rag-store:vectorize"},
			Attributes: map[string]any{"description": ix.Description}})
	}

	type instance struct {
		ID          string  `json:"id"`
		AIGatewayID *string `json:"ai_gateway_id"`
		Enable      bool    `json:"enable"`
	}
	rags, err := list[instance](ctx, c, "/ai-search/instances")
	if err != nil {
		return nil, err
	}
	for _, r := range rags {
		out = append(out, integration.Target{Kind: "cloudflare-ai-search", Name: r.ID, Ref: "ai-search/" + r.ID, Signals: []string{"rag-store:ai-search"},
			Attributes: map[string]any{"ai_gateway": deref(r.AIGatewayID), "enabled": r.Enable}})
	}

	type tunnel struct {
		ID     string `json:"id"`
		Name   string `json:"name"`
		Status string `json:"status"`
	}
	tunnels, err := list[tunnel](ctx, c, "/cfd_tunnel?is_deleted=false")
	if err != nil {
		return nil, err
	}
	for _, t := range tunnels {
		out = append(out, integration.Target{Kind: "cloudflare-tunnel", Name: t.Name, Ref: "tunnel/" + t.ID, Attributes: map[string]any{"status": t.Status}})
	}
	return out, nil
}

// workerTarget turns a Worker into a target when its bindings or name mark it as an agent or MCP server. covered is
// nil when Access applications could not be read.
func workerTarget(s script, bindings []binding, hosts []string, workersDev string, covered func(string) bool, r *integration.Rules) (integration.Target, bool) {
	var signals, classes []string
	vals := map[string]string{}
	mcp := mcpName.MatchString(s.ID)
	for _, b := range bindings {
		switch b.Type {
		case "ai", "vectorize", "browser", "ai_search", "ai_search_namespace":
			signals = append(signals, "binding:"+b.Type+":"+b.Name)
		case "durable_object_namespace":
			if agentClass.MatchString(b.ClassName) {
				signals = append(signals, "agent-class:"+b.ClassName)
				classes = append(classes, b.ClassName)
				mcp = mcp || mcpName.MatchString(b.ClassName)
			}
		case "secret_text", "secrets_store_secret":
			vals[b.Name] = "" // a secret reference: the value is never returned
		case "plain_text":
			vals[b.Name] = b.Text
		}
	}
	sg, findings := r.EnvSignals("Worker "+s.ID, vals)
	signals = append(signals, sg...)
	if len(signals) == 0 && !mcp {
		return integration.Target{}, false
	}
	kind, what := "cloudflare-agent-worker", "Agent"
	if mcp {
		kind, what = "cloudflare-mcp-worker", "MCP server"
		signals = append(signals, "mcp:"+s.ID)
	}
	var keys []string
	for n, v := range vals {
		if v == "" && r.IsLLMEnv(n) {
			keys = append(keys, n)
		}
	}
	if len(keys) > 0 {
		slices.Sort(keys)
		findings = append(findings, integration.Finding{Severity: integration.SevMedium, Rule: "cloudflare/provider-key-in-agent",
			Title:  "Model provider key bound to the agent Worker",
			Detail: strings.Join(keys, ", ") + " is readable by the agent's code; a tool that reaches env leaks it. Call the model through AI Gateway with stored provider keys (BYOK) instead."})
	}
	all := hosts
	if workersDev != "" {
		all = append(slices.Clone(hosts), workersDev)
	}
	if covered != nil {
		var open []string
		for _, h := range all {
			if !covered(h) {
				open = append(open, h)
			}
		}
		sev := integration.SevMedium
		if mcp {
			sev = integration.SevHigh // an open MCP server hands its tools to anyone
		}
		switch {
		case len(open) == len(all) && len(all) > 0:
			findings = append(findings, integration.Finding{Severity: sev, Rule: "cloudflare/agent-without-access",
				Title: what + " reachable without Cloudflare Access", Detail: strings.Join(open, ", ")})
		case len(open) > 0:
			findings = append(findings, integration.Finding{Severity: sev, Rule: "cloudflare/access-bypass-host",
				Title: what + " has Access on some hostnames but not on " + strings.Join(open, ", "), Detail: "Disable the workers.dev route (and preview URLs) or put the same Access application in front of every hostname."})
		}
	}
	return integration.Target{Kind: kind, Name: s.ID, Ref: "worker/" + s.ID, Signals: signals, Findings: findings,
		Attributes: map[string]any{"hostnames": all, "agent_classes": classes, "access_checked": covered != nil}}, true
}

type gateway struct {
	ID             string `json:"id"`
	CollectLogs    bool   `json:"collect_logs"`
	Authentication bool   `json:"authentication"`
	DLP            *struct {
		Enabled bool `json:"enabled"`
	} `json:"dlp"`
	RateLimit *int `json:"rate_limiting_limit"`
}

func gatewayTarget(g *gateway) integration.Target {
	t := integration.Target{Kind: "cloudflare-ai-gateway", Name: g.ID, Ref: "ai-gateway/" + g.ID, Signals: []string{"llm-gateway:" + g.ID},
		Attributes: map[string]any{"collect_logs": g.CollectLogs, "authentication": g.Authentication, "dlp": g.DLP != nil && g.DLP.Enabled, "rate_limited": g.RateLimit != nil}}
	if !g.CollectLogs {
		t.Findings = append(t.Findings, integration.Finding{Severity: integration.SevMedium, Rule: "cloudflare/ai-gateway-logging-off",
			Title: "AI Gateway does not log requests", Detail: "Without logs there is no record of what an injected agent sent to the model, and production canaries cannot be spotted in prompts."})
	}
	if !g.Authentication {
		t.Findings = append(t.Findings, integration.Finding{Severity: integration.SevMedium, Rule: "cloudflare/ai-gateway-unauthenticated",
			Title: "AI Gateway accepts unauthenticated requests", Detail: "Anyone who learns the gateway URL can spend through it. Turn on Authenticated Gateway."})
	}
	if g.DLP == nil || !g.DLP.Enabled {
		t.Findings = append(t.Findings, integration.Finding{Severity: integration.SevLow, Rule: "cloudflare/ai-gateway-no-dlp",
			Title: "AI Gateway has no DLP policy", Detail: "Secrets and personal data in prompts and responses pass unchecked."})
	}
	return t
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func orDefault(v, d string) string {
	if strings.TrimSpace(v) == "" {
		return d
	}
	return v
}
