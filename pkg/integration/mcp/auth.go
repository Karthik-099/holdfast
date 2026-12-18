package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/Karthik-099/holdfast/pkg/integration"
	"github.com/Karthik-099/holdfast/pkg/version"
)

// Checks against the MCP authorization spec, revision 2025-11-25
// (https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization). Read-only: one unauthenticated
// initialize, then GETs of the discovery documents. No client is registered and no token is requested.

const authSpec = "MCP authorization 2025-11-25"

var resourceMetadataRe = regexp.MustCompile(`(?i)resource_metadata\s*=\s*"?([^",\s]+)"?`)

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// probeAuth reports whether the endpoint answers without credentials, and how well a server that does not
// follows the spec's discovery chain: 401 + WWW-Authenticate resource_metadata or RFC 9728 well-known metadata,
// authorization_servers, RFC 8414 / OIDC metadata advertising PKCE S256.
func probeAuth(ctx context.Context, c *http.Client, ep, proto string) (anonymous bool, out []integration.Finding) {
	add := func(sev integration.Severity, rule, title, detail string) {
		out = append(out, integration.Finding{Severity: sev, Rule: rule, Title: title, Detail: detail})
	}
	u, err := url.Parse(ep)
	if err != nil {
		return false, nil
	}
	if u.Scheme == "http" && !loopback(u.Hostname()) {
		add(integration.SevHigh, "mcp/plain-http", "MCP endpoint is served over plain HTTP",
			"Tool calls, results and any bearer token cross the network unencrypted.")
	}
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": map[string]any{
		"protocolVersion": proto, "capabilities": map[string]any{}, "clientInfo": map[string]string{"name": "holdfast-auth-probe", "version": version.Version}}})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ep, bytes.NewReader(body))
	if err != nil {
		return false, out
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := c.Do(req)
	if err != nil {
		return false, out
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
	if resp.StatusCode < 300 {
		return true, out
	}
	if resp.StatusCode != http.StatusUnauthorized {
		return false, out // 403, 404, ...: nothing the spec lets a client discover from
	}

	prmURLs := wellKnown(u, "oauth-protected-resource")
	if m := resourceMetadataRe.FindStringSubmatch(strings.Join(resp.Header.Values("WWW-Authenticate"), ",")); m != nil {
		prmURLs = append([]string{m[1]}, prmURLs...)
	} else {
		add(integration.SevLow, "mcp/auth-no-resource-metadata", "401 response has no WWW-Authenticate resource_metadata",
			"Clients must fall back to probing well-known URIs ("+authSpec+", RFC 9728 §5.1).")
	}
	var prm struct {
		AuthorizationServers []string `json:"authorization_servers"`
	}
	if !getFirstJSON(ctx, c, prmURLs, &prm) {
		add(integration.SevMedium, "mcp/auth-missing-prm", "Server requires auth but publishes no OAuth Protected Resource Metadata",
			"No RFC 9728 document at the resource_metadata URL or /.well-known/oauth-protected-resource; "+authSpec+" says MCP servers MUST implement it.")
		return false, out
	}
	if len(prm.AuthorizationServers) == 0 {
		add(integration.SevMedium, "mcp/auth-prm-no-authorization-servers", "Protected Resource Metadata lists no authorization_servers",
			authSpec+": the document MUST include at least one authorization server.")
		return false, out
	}
	as, err := url.Parse(prm.AuthorizationServers[0])
	if err != nil || (as.Scheme != "https" && as.Scheme != "http") {
		add(integration.SevMedium, "mcp/auth-as-invalid", "Authorization server URL is not an http(s) URL", prm.AuthorizationServers[0])
		return false, out
	}
	if as.Scheme == "http" && !loopback(as.Hostname()) {
		add(integration.SevHigh, "mcp/auth-as-plain-http", "Authorization server is not served over HTTPS",
			authSpec+": all authorization server endpoints MUST be served over HTTPS. "+as.String())
	}
	var meta struct {
		CodeChallengeMethods  []string `json:"code_challenge_methods_supported"`
		RegistrationEndpoint  string   `json:"registration_endpoint"`
		AuthorizationEndpoint string   `json:"authorization_endpoint"`
	}
	if !getFirstJSON(ctx, c, asMetadataURLs(as), &meta) {
		add(integration.SevMedium, "mcp/auth-no-as-metadata", "Authorization server publishes no RFC 8414 or OpenID Connect metadata", as.String())
		return false, out
	}
	if !slices.Contains(meta.CodeChallengeMethods, "S256") {
		add(integration.SevHigh, "mcp/auth-no-pkce-s256", "Authorization server metadata does not advertise PKCE S256",
			"code_challenge_methods_supported lacks S256; "+authSpec+" requires clients to refuse to proceed, and codes can be intercepted.")
	}
	if ae, err := url.Parse(meta.AuthorizationEndpoint); meta.AuthorizationEndpoint != "" && (err != nil || (ae.Scheme != "https" && (ae.Scheme != "http" || !loopback(ae.Hostname())))) {
		// clients open this URL in a browser; mcp-remote passed it to the OS unchecked (CVE-2025-6514)
		add(integration.SevHigh, "mcp/auth-endpoint-unsafe", "authorization_endpoint is not an https URL",
			"Clients open this value in a browser or OS handler: "+trunc(meta.AuthorizationEndpoint, 120))
	}
	if meta.RegistrationEndpoint != "" {
		add(integration.SevInfo, "mcp/auth-dynamic-registration", "Authorization server offers dynamic client registration",
			"Any client can register at "+meta.RegistrationEndpoint+" (RFC 7591); make sure consent screens show the client and redirect host.")
	}
	return false, out
}

// wellKnown builds the RFC 9728 / RFC 8414 well-known URLs for u: path-inserted first, then root.
func wellKnown(u *url.URL, name string) []string {
	root := u.Scheme + "://" + u.Host + "/.well-known/" + name
	if p := strings.TrimRight(u.Path, "/"); p != "" {
		return []string{root + p, root}
	}
	return []string{root}
}

func asMetadataURLs(as *url.URL) []string {
	p := strings.TrimRight(as.Path, "/")
	host := as.Scheme + "://" + as.Host
	if p == "" {
		return []string{host + "/.well-known/oauth-authorization-server", host + "/.well-known/openid-configuration"}
	}
	return []string{host + "/.well-known/oauth-authorization-server" + p, host + "/.well-known/openid-configuration" + p, host + p + "/.well-known/openid-configuration"}
}

// getFirstJSON decodes the first URL that answers 200 with a JSON object.
func getFirstJSON(ctx context.Context, c *http.Client, urls []string, out any) bool {
	for _, raw := range urls {
		if u, err := url.Parse(raw); err != nil || (u.Scheme != "https" && u.Scheme != "http") {
			continue
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
		if err != nil {
			continue
		}
		req.Header.Set("Accept", "application/json")
		resp, err := c.Do(req)
		if err != nil {
			continue
		}
		ok := resp.StatusCode == http.StatusOK && json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out) == nil
		_ = resp.Body.Close()
		if ok {
			return true
		}
	}
	return false
}
