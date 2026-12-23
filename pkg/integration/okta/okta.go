// Package okta reads which OAuth/OIDC apps (the identities agents use) exist in an Okta org, which groups are
// assigned to them and which Okta API scopes they were granted. Each assignment and scope becomes a blast Grant,
// so attack paths can show what an agent holding the app's credentials could do. Read-only, with an API token.
package okta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/pkg/blast"
	"github.com/Karthik-099/holdfast/pkg/integration"
	"github.com/Karthik-099/holdfast/pkg/netguard"
)

// Provider is registered with a guarded client; tests set HTTP.
type Provider struct{ HTTP *http.Client }

// oktaHosts are the only hosts the SSWS token is sent to; tests add the fake's.
// shortcut: Okta custom URL domains are refused; allow them here if a customer needs one.
var oktaHosts = []string{".okta.com", ".oktapreview.com", ".okta-emea.com", ".okta-gov.com", ".okta.mil"}

const maxPages = 10 // 200 apps a page

func init() { integration.Register(Provider{}) }

func (Provider) Spec() integration.Spec {
	return integration.Spec{
		Provider: "okta", Name: "Okta", Category: "Identity",
		Description: "Lists the OAuth and OIDC apps agents sign in with, the groups assigned to each and the Okta API scopes granted to it, and records them as permissions so attack paths include the identity step. Flags apps that can manage users, groups, apps or admin roles.",
		Discovers:   []string{"okta-oauth-app"},
		Permissions: "An API token of a Read-Only Administrator (Security → API → Tokens). Holdfast only reads apps, their groups and their grants.",
		Fields: []integration.Field{
			{Key: "org_url", Label: "Okta org URL", Type: integration.Text, Required: true, Placeholder: "https://acme.okta.com"},
			{Key: "api_token", Label: "API token", Type: integration.Secret, Required: true},
		},
	}
}

type client struct {
	hc         *http.Client
	base, auth string
}

func (p Provider) client(env integration.Env) (*client, error) {
	base, err := integration.BaseURL(env.Get("org_url", ""), "")
	if err != nil {
		return nil, fmt.Errorf("org_url: %w", err)
	}
	u, _ := url.Parse(base)
	if u.Path != "" || !slices.ContainsFunc(oktaHosts, func(h string) bool { return strings.HasSuffix(u.Hostname(), h) }) {
		return nil, errors.New("org_url must be your Okta org, like https://acme.okta.com")
	}
	hc := p.HTTP
	if hc == nil {
		hc = netguard.Client(30 * time.Second)
	}
	return &client{hc: hc, base: base, auth: "SSWS " + env.Get("api_token", "")}, nil
}

var nextLink = regexp.MustCompile(`<([^>]+)>;\s*rel="next"`)

// list reads a list endpoint, following Link rel="next" within the org only.
func list[T any](ctx context.Context, c *client, path string) ([]T, error) {
	var all []T
	u := c.base + path
	for range maxPages {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Authorization", c.auth)
		resp, err := c.hc.Do(req)
		if err != nil {
			return nil, err
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, integration.MaxResponse+1))
		_ = resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK || len(b) > integration.MaxResponse {
			var e struct {
				ErrorSummary string `json:"errorSummary"`
			}
			_ = json.Unmarshal(b, &e)
			return nil, fmt.Errorf("okta GET %s: %s %s", req.URL.Path, resp.Status, e.ErrorSummary)
		}
		var page []T
		if err := json.Unmarshal(b, &page); err != nil {
			return nil, fmt.Errorf("okta GET %s: unexpected response: %w", req.URL.Path, err)
		}
		all = append(all, page...)
		m := nextLink.FindStringSubmatch(resp.Header.Get("Link"))
		if m == nil {
			return all, nil
		}
		if !strings.HasPrefix(m[1], c.base+"/") {
			return nil, fmt.Errorf("okta: refusing a next link outside %s", c.base) // never send the token elsewhere
		}
		u = m[1]
	}
	return all, nil // shortcut: stops after maxPages pages
}

type app struct {
	ID         string `json:"id"`
	Label      string `json:"label"`
	Status     string `json:"status"`
	SignOnMode string `json:"signOnMode"`
	Settings   struct {
		OAuthClient struct {
			ApplicationType string   `json:"application_type"`
			GrantTypes      []string `json:"grant_types"`
		} `json:"oauthClient"`
	} `json:"settings"`
	Credentials struct {
		OAuthClient struct {
			ClientID string `json:"client_id"`
		} `json:"oauthClient"`
	} `json:"credentials"`
}

type groupAssignment struct {
	ID       string `json:"id"`
	Embedded struct {
		Group struct {
			Profile struct {
				Name string `json:"name"`
			} `json:"profile"`
		} `json:"group"`
	} `json:"_embedded"`
}

type scopeGrant struct {
	ScopeID string `json:"scopeId"`
	Status  string `json:"status"`
	Issuer  string `json:"issuer"`
}

func (p Provider) Test(ctx context.Context, env integration.Env) (integration.TestResult, error) {
	c, err := p.client(env)
	if err == nil {
		_, err = list[app](ctx, c, "/api/v1/apps?limit=1")
	}
	if err != nil {
		return integration.TestResult{Message: err.Error()}, nil
	}
	return integration.TestResult{OK: true, Message: "Okta accepted the token: apps are readable."}, nil
}

// escalating are the Okta API scopes that let an app grant itself, or any user, more access.
var escalating = []string{"okta.users.manage", "okta.groups.manage", "okta.apps.manage", "okta.roles.manage", "okta.clients.manage",
	"okta.authorizationServers.manage", "okta.policies.manage", "okta.idps.manage", "okta.factors.manage", "okta.userTypes.manage"}

// scopeGrantOf classifies one granted Okta API scope.
func scopeGrantOf(identity, org string, s scopeGrant) blast.Grant {
	g := blast.Grant{Identity: identity, Actions: []string{s.ScopeID}, Resource: org, Via: "Okta API scope grant"}
	switch {
	case slices.Contains(escalating, s.ScopeID):
		g.Risk, g.Why = "critical", "privilege escalation: can create or change users, groups, apps or admin roles in Okta"
	case strings.HasSuffix(s.ScopeID, ".manage"):
		g.Risk, g.Why = "medium", "can change Okta configuration"
	case strings.HasPrefix(s.ScopeID, "okta.users.") || strings.HasPrefix(s.ScopeID, "okta.logs."):
		g.Risk, g.Why = "medium", "reads the directory or the system log"
	default:
		g.Risk, g.Why = "low", "read-only metadata"
	}
	return g
}

func (p Provider) Discover(ctx context.Context, env integration.Env) ([]integration.Target, error) {
	c, err := p.client(env)
	if err != nil {
		return nil, err
	}
	apps, err := list[app](ctx, c, "/api/v1/apps?limit=200&filter="+url.QueryEscape(`status eq "ACTIVE"`))
	if err != nil {
		return nil, err
	}
	var out []integration.Target
	for _, a := range apps {
		if a.SignOnMode != "OPENID_CONNECT" && a.SignOnMode != "OAUTH_2_0" {
			continue // SAML and bookmark apps are people's logins, not agent identities
		}
		groups, err := list[groupAssignment](ctx, c, "/api/v1/apps/"+url.PathEscape(a.ID)+"/groups?expand=group&limit=200")
		if err != nil {
			return nil, err
		}
		scopes, err := list[scopeGrant](ctx, c, "/api/v1/apps/"+url.PathEscape(a.ID)+"/grants")
		if err != nil {
			return nil, err
		}
		identity := "okta:" + a.Credentials.OAuthClient.ClientID
		if a.Credentials.OAuthClient.ClientID == "" {
			identity = "okta:" + a.ID
		}
		var grants []blast.Grant
		var names, granted []string
		for _, g := range groups {
			name := g.Embedded.Group.Profile.Name
			if name == "" {
				name = g.ID
			}
			names = append(names, name)
			gr := blast.Grant{Identity: identity, Actions: []string{"sign-in"}, Resource: "okta-group:" + name, Via: "Okta group assignment",
				Risk: "low", Why: "members of this group can sign in to the app and delegate their access to it"}
			if name == "Everyone" {
				gr.Risk, gr.Why = "medium", "every user in the org can sign in to the app and delegate their access to it"
			}
			grants = append(grants, gr)
		}
		var findings []integration.Finding
		for _, s := range scopes {
			if s.Status != "" && s.Status != "ACTIVE" {
				continue
			}
			g := scopeGrantOf(identity, c.base, s)
			grants = append(grants, g)
			granted = append(granted, s.ScopeID)
			if g.Risk == "critical" {
				findings = append(findings, integration.Finding{Severity: integration.SevHigh, Rule: "okta/app-admin-scope",
					Title:  fmt.Sprintf("%s can %s", a.Label, s.ScopeID),
					Detail: "An agent holding this app's credentials can change who has access in Okta. Grant only the read scopes the agent's tools need."})
			}
		}
		blast.Sort(grants)
		slices.Sort(names)
		slices.Sort(granted)
		out = append(out, integration.Target{Kind: "okta-oauth-app", Name: a.Label, Ref: c.base + "/apps/" + a.ID, Signals: []string{"identity:okta"}, Findings: findings,
			Attributes: map[string]any{"app_id": a.ID, "client_id": a.Credentials.OAuthClient.ClientID, "application_type": a.Settings.OAuthClient.ApplicationType,
				"grant_types": a.Settings.OAuthClient.GrantTypes, "groups": names, "scopes": granted, "permissions": grants}})
	}
	return out, nil
}
