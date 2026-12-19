package config

import (
	"fmt"
	"net/url"
	"path"
	"strings"
	"time"
)

// Identity maps IdP groups to roles and teams (OIDC sign-in and SCIM alike), names the super-admins, and holds
// the CI federation trust rules for POST /api/v1/auth/token-exchange.
type Identity struct {
	// GroupsClaim is the ID-token claim holding the user's groups (Okta, Keycloak, Dex: "groups"; Entra ID:
	// "groups" with object ids, or "roles" for app roles).
	GroupsClaim string `yaml:"groups_claim" env:"HOLDFAST_OIDC_GROUPS_CLAIM"`
	// RoleMap: group -> org role; the highest mapped role wins. When set, roles are re-evaluated at every sign-in
	// and every SCIM group change, so removing someone from a group demotes them. A user in no mapped group
	// gets auth.oidc.default_role.
	RoleMap map[string]string `yaml:"role_map"`
	// RequiredGroups: when set, only members of at least one of these groups may sign in with SSO.
	RequiredGroups []string `yaml:"required_groups" env:"HOLDFAST_OIDC_REQUIRED_GROUPS"`
	// TeamMap: group -> "team:role" (e.g. payments-approvers: "payments:approver"). Teams are created on first use;
	// the highest role per team wins; memberships from the IdP are replaced at every sign-in / SCIM change.
	TeamMap map[string]string `yaml:"team_map"`
	// Superadmins may list, create and suspend orgs (emails, comma-separated in the environment).
	Superadmins []string `yaml:"superadmins" env:"HOLDFAST_SUPERADMINS"`
	// CITrust exchanges CI OIDC tokens (GitHub Actions, GitLab CI) for short-lived service-account tokens.
	CITrust []CITrust `yaml:"ci_trust"`
}

// CITrust is one federation rule. Every entry of Claims must match the token (path.Match globs, e.g.
// ref: "refs/heads/*"); Claims must pin the repository or project so no other repository on the same CI
// provider can mint tokens.
type CITrust struct {
	Name           string            `yaml:"name"`
	Issuer         string            `yaml:"issuer"`   // https://token.actions.githubusercontent.com | https://gitlab.com
	Audience       string            `yaml:"audience"` // the aud the job requests, e.g. "holdfast"
	JWKSURL        string            `yaml:"jwks_url"` // optional; default from the issuer's discovery document
	Org            string            `yaml:"org"`      // org name
	ServiceAccount string            `yaml:"service_account"`
	Scopes         []string          `yaml:"scopes"`
	Team           string            `yaml:"team"` // optional team name the token is bound to
	TTL            Duration          `yaml:"ttl"`  // default 15m, at most 1h
	Claims         map[string]string `yaml:"claims"`
}

// TokenScopes is every scope a token may carry. "read" allows every GET under /api/v1.
var TokenScopes = []string{"read", "gate:read", "runs:create", "runs:read", "findings:read", "sightings:write",
	"canaries:generate", "halts:create", "vulns:read", "scim"}

func validScope(s string) bool {
	for _, v := range TokenScopes {
		if v == s {
			return true
		}
	}
	return false
}

// TeamGrant parses a TeamMap value "team:role".
func TeamGrant(v string) (team, role string, ok bool) {
	i := strings.LastIndex(v, ":")
	if i <= 0 {
		return "", "", false
	}
	team, role = strings.TrimSpace(v[:i]), strings.TrimSpace(v[i+1:])
	return team, role, team != "" && validRoles[role]
}

// pinClaims are the claims that name one repository or project; a rule must match at least one of them.
var pinClaims = []string{"repository", "repository_id", "project_path", "project_id", "sub"}

func (id Identity) validate(req func(bool, string, ...any)) {
	for g, r := range id.RoleMap {
		req(validRoles[r], "identity.role_map[%q]: %q is not a role", g, r)
	}
	for g, v := range id.TeamMap {
		_, _, ok := TeamGrant(v)
		req(ok, "identity.team_map[%q] must be \"team:role\", got %q", g, v)
	}
	seen := map[string]bool{}
	for i, c := range id.CITrust {
		at := fmt.Sprintf("identity.ci_trust[%d]", i)
		req(c.Name != "" && !seen[c.Name], "%s.name is required and must be unique", at)
		seen[c.Name] = true
		u, err := url.Parse(c.Issuer)
		req(err == nil && u.Scheme == "https" && u.Host != "", "%s.issuer must be an https URL", at)
		req(c.Audience != "", "%s.audience is required (the job requests a token for it)", at)
		req(c.Org != "" && c.ServiceAccount != "", "%s needs org and service_account", at)
		req(len(c.Scopes) > 0, "%s.scopes must name at least one scope", at)
		for _, s := range c.Scopes {
			req(validScope(s) && s != "scim", "%s.scopes: %q is not a scope a CI token may hold", at, s)
		}
		req(c.TTL.D() >= 0 && c.TTL.D() <= time.Hour, "%s.ttl must be at most 1h", at)
		pinned := false
		for _, k := range pinClaims {
			if v := c.Claims[k]; v != "" && !strings.HasPrefix(v, "*") {
				pinned = true
			}
		}
		req(pinned, "%s.claims must pin repository, repository_id, project_path, project_id or sub (without a leading wildcard)", at)
		for k, v := range c.Claims {
			_, err := path.Match(v, "")
			req(err == nil, "%s.claims[%q]: bad pattern %q", at, k, v)
		}
	}
}
