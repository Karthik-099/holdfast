// Package external checks the internet-facing attack surface of AI infrastructure on domains the
// organisation has proved it controls. Ownership proof is mandatory: nothing is probed on a domain
// until a DNS TXT record carrying the integration's verification token is published on it.
package external

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Karthik-099/holdfast/pkg/integration"
)

// TokenKey is the config key the control plane injects at lease time; users never set it.
const TokenKey = "_verify_token"

// VerifyToken is unique per integration, so one tenant's record can never authorise another tenant's scan.
func VerifyToken(integrationID string) string {
	sum := sha256.Sum256([]byte("holdfast-verify:" + integrationID))
	return "holdfast-verify=" + hex.EncodeToString(sum[:16])
}

// replaced in tests
var (
	lookupTXT  = net.DefaultResolver.LookupTXT
	lookupHost = net.DefaultResolver.LookupHost
	ctLogURL   = "https://crt.sh/?q=%25.{domain}&output=json"
)

const defaultPorts = "443,8443,11434,8000,4000,8080,7860,8888,6333,3000"

type Provider struct{}

func init() { integration.Register(Provider{}) }

func (Provider) Spec() integration.Spec {
	return integration.Spec{
		Provider: "external", Name: "External exposure (DNS-verified)", Category: "Network",
		Description: "Finds model servers, OpenAI-compatible gateways, MCP endpoints, notebooks and vector databases exposed to the internet on domains you own, and checks their TLS.",
		Discovers:   []string{"external-host"},
		Permissions: "Outbound TCP from the runner to your public hosts. Before any probe, publish a TXT record with this integration's verification token on each domain (open the integration's History to copy it).",
		Fields: []integration.Field{
			{Key: "domains", Label: "Domains", Type: integration.TextArea, Required: true, Placeholder: "example.com", Help: "Apex domains, one per line. Each must carry the TXT verification record; unverified domains are skipped."},
			{Key: "hosts", Label: "Extra hostnames", Type: integration.TextArea, Placeholder: "ai.example.com", Help: "Hostnames to check besides the apex. Must be under a verified domain."},
			{Key: "ct_logs", Label: "Find subdomains in Certificate Transparency logs", Type: integration.Bool, Default: "true"},
			{Key: "ports", Label: "Ports", Type: integration.Text, Default: defaultPorts, Help: "Ollama 11434, vLLM 8000, LiteLLM 4000, Gradio 7860, Jupyter 8888, Qdrant 6333."},
			{Key: "max_hosts", Label: "Max hosts", Type: integration.Number, Default: "50"},
			{Key: "timeout_secs", Label: "Per-probe timeout (seconds)", Type: integration.Number, Default: "3"},
			{Key: "allow_private", Label: "Allow private addresses", Type: integration.Bool, Help: "Off by default so a public name pointing at an internal IP is never probed from the runner."},
		},
	}
}

type checker struct {
	env     integration.Env
	timeout time.Duration
	client  *http.Client
}

func newChecker(env integration.Env) *checker {
	secs, _ := strconv.Atoi(env.Get("timeout_secs", "3"))
	t := time.Duration(max(1, min(secs, 30))) * time.Second
	return &checker{env: env, timeout: t, client: &http.Client{
		Timeout: t,
		// Probes look at exposure, not certificate validity: TLS is checked separately and reported.
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, Proxy: nil}, //nolint:gosec // G402: deliberate, see above
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// verified returns the domains whose TXT records carry the token, and a reason for each that does not.
func verified(ctx context.Context, env integration.Env) (ok []string, failed map[string]string) {
	token := env.Config[TokenKey]
	failed = map[string]string{}
	for _, d := range env.List("domains") {
		d = strings.ToLower(strings.TrimSuffix(d, "."))
		if token == "" {
			failed[d] = "no verification token (upgrade the control plane)"
			continue
		}
		recs, err := lookupTXT(ctx, d)
		if err != nil {
			failed[d] = "TXT lookup failed: " + err.Error()
			continue
		}
		if slices.Contains(recs, token) {
			ok = append(ok, d)
		} else {
			failed[d] = "TXT record " + token + " not found"
		}
	}
	return ok, failed
}

func (Provider) Test(ctx context.Context, env integration.Env) (integration.TestResult, error) {
	ok, failed := verified(ctx, env)
	if len(ok) == 0 {
		return integration.TestResult{Message: "No domain is verified yet. Publish the TXT record shown on this page.", Details: map[string]any{"failed": failed}}, nil
	}
	return integration.TestResult{OK: len(failed) == 0, Message: fmt.Sprintf("%d of %d domains verified", len(ok), len(ok)+len(failed)),
		Details: map[string]any{"verified": ok, "failed": failed}}, nil
}

func under(host string, domains []string) bool {
	for _, d := range domains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

func (c *checker) ctNames(ctx context.Context, domain string) []string {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, strings.ReplaceAll(ctLogURL, "{domain}", url.QueryEscape(domain)), nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil
	}
	defer func() { _ = resp.Body.Close() }()
	var rows []struct {
		NameValue string `json:"name_value"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 20<<20)).Decode(&rows) != nil {
		return nil
	}
	var out []string
	for _, r := range rows {
		for _, n := range strings.Split(r.NameValue, "\n") {
			n = strings.ToLower(strings.TrimSpace(n))
			if n != "" && !strings.Contains(n, "*") {
				out = append(out, n)
			}
		}
	}
	return out
}

func publicIP(ip net.IP) bool {
	return !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast() && !ip.IsUnspecified() && !ip.IsMulticast()
}

func (Provider) Discover(ctx context.Context, env integration.Env) ([]integration.Target, error) {
	domains, failed := verified(ctx, env)
	if len(domains) == 0 {
		return nil, fmt.Errorf("no verified domains: %v", failed)
	}
	c := newChecker(env)
	names := slices.Clone(domains)
	for _, h := range env.List("hosts") {
		if h = strings.ToLower(h); under(h, domains) {
			names = append(names, h)
		}
	}
	if env.Get("ct_logs", "true") == "true" {
		for _, d := range domains {
			for _, n := range c.ctNames(ctx, d) {
				if under(n, domains) {
					names = append(names, n)
				}
			}
		}
	}
	slices.Sort(names)
	names = slices.Compact(names)
	maxHosts, _ := strconv.Atoi(env.Get("max_hosts", "50"))
	names = names[:min(len(names), max(1, maxHosts))]
	var ports []int
	for _, p := range strings.Split(env.Get("ports", defaultPorts), ",") {
		if n, err := strconv.Atoi(strings.TrimSpace(p)); err == nil && n > 0 && n < 65536 {
			ports = append(ports, n)
		}
	}

	out := make([]*integration.Target, len(names))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for i, name := range names {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			out[i] = c.host(ctx, name, ports)
		}()
	}
	wg.Wait()
	var ts []integration.Target
	for _, t := range out {
		if t != nil {
			ts = append(ts, *t)
		}
	}
	return ts, nil
}

func (c *checker) host(ctx context.Context, name string, ports []int) *integration.Target {
	addrs, err := lookupHost(ctx, name)
	if err != nil || len(addrs) == 0 {
		return nil
	}
	ip := net.ParseIP(addrs[0])
	if ip == nil || (!publicIP(ip) && !c.env.Bool("allow_private")) {
		return nil
	}
	t := &integration.Target{Kind: "external-host", Name: name, Ref: name, Attributes: map[string]any{"address": addrs[0]}}
	var open []int
	for _, p := range ports {
		conn, err := (&net.Dialer{Timeout: c.timeout}).DialContext(ctx, "tcp", net.JoinHostPort(addrs[0], strconv.Itoa(p)))
		if err != nil {
			continue
		}
		_ = conn.Close()
		open = append(open, p)
		t.Signals = append(t.Signals, "open-port:"+strconv.Itoa(p))
		c.fingerprint(ctx, t, name, addrs[0], p)
	}
	if len(open) == 0 {
		return nil
	}
	t.Attributes["open_ports"] = open
	return t
}

type probe struct {
	path, service, rule, title string
	sev                        integration.Severity
	match                      func(body string, h http.Header) bool
}

var probes = []probe{
	{"/api/tags", "ollama", "exposed-ollama", "Ollama API reachable without authentication", integration.SevCritical,
		func(b string, _ http.Header) bool { return strings.Contains(b, `"models"`) }},
	{"/v1/models", "openai-compatible", "exposed-llm-api", "OpenAI-compatible model API (vLLM, LiteLLM, ...) answers without authentication", integration.SevHigh,
		func(b string, _ http.Header) bool {
			return strings.Contains(b, `"data"`) && strings.Contains(b, `"object"`)
		}},
	{"/sse", "mcp", "exposed-mcp", "MCP server endpoint reachable from the internet", integration.SevHigh,
		func(_ string, h http.Header) bool {
			return strings.HasPrefix(h.Get("Content-Type"), "text/event-stream")
		}},
	{"/api", "jupyter", "exposed-jupyter", "Jupyter server reachable from the internet", integration.SevCritical,
		func(b string, _ http.Header) bool {
			return strings.Contains(b, `"version"`) && strings.Contains(strings.ToLower(b), "jupyter")
		}},
	{"/collections", "qdrant", "exposed-vector-db", "Vector database API reachable without authentication", integration.SevHigh,
		func(b string, _ http.Header) bool { return strings.Contains(b, `"collections"`) }},
	{"/config", "gradio", "exposed-gradio", "Gradio app reachable from the internet", integration.SevMedium,
		func(b string, _ http.Header) bool {
			return strings.Contains(b, `"gradio_version"`) || strings.Contains(b, `"components"`)
		}},
}

func (c *checker) fingerprint(ctx context.Context, t *integration.Target, name, addr string, port int) {
	hostport := net.JoinHostPort(addr, strconv.Itoa(port))
	for _, scheme := range []string{"https", "http"} {
		tlsOK := scheme == "https" && c.checkTLS(ctx, t, name, hostport)
		if scheme == "https" && !tlsOK {
			continue
		}
		for _, p := range probes {
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+hostport+p.path, nil)
			req.Host = name
			resp, err := c.client.Do(req)
			if err != nil {
				continue
			}
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK && p.match(string(body), resp.Header) {
				t.Signals = append(t.Signals, "service:"+p.service)
				t.Findings = append(t.Findings, integration.Finding{Severity: p.sev, Rule: p.rule + "/" + strconv.Itoa(port), Title: p.title,
					Detail: fmt.Sprintf("%s://%s:%d%s returned 200 without credentials", scheme, name, port, p.path)})
				if scheme == "http" && (p.service == "ollama" || p.service == "openai-compatible" || p.service == "mcp") {
					t.Findings = append(t.Findings, integration.Finding{Severity: integration.SevMedium, Rule: "plaintext-ai-api/" + strconv.Itoa(port),
						Title: "AI API served over plain HTTP", Detail: "Prompts, completions and any API keys cross the internet unencrypted."})
				}
			}
		}
		return // a port speaks one protocol
	}
}

// checkTLS reports whether the port speaks TLS and records certificate problems as findings.
func (c *checker) checkTLS(ctx context.Context, t *integration.Target, name, hostport string) bool {
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: c.timeout}, Config: &tls.Config{ServerName: name, InsecureSkipVerify: true}} //nolint:gosec // G402: inspected below
	conn, err := d.DialContext(ctx, "tcp", hostport)
	if err != nil {
		return false
	}
	defer func() { _ = conn.Close() }()
	st := conn.(*tls.Conn).ConnectionState()
	if len(st.PeerCertificates) == 0 {
		return true
	}
	leaf := st.PeerCertificates[0]
	_, port, _ := net.SplitHostPort(hostport)
	left := time.Until(leaf.NotAfter)
	switch {
	case left < 0:
		t.Findings = append(t.Findings, integration.Finding{Severity: integration.SevHigh, Rule: "tls-expired/" + port, Title: "TLS certificate expired",
			Detail: "Expired " + leaf.NotAfter.Format(time.DateOnly)})
	case left < 21*24*time.Hour:
		t.Findings = append(t.Findings, integration.Finding{Severity: integration.SevMedium, Rule: "tls-expiring/" + port, Title: "TLS certificate expires within 21 days",
			Detail: "Expires " + leaf.NotAfter.Format(time.DateOnly)})
	}
	if leaf.VerifyHostname(name) != nil {
		t.Findings = append(t.Findings, integration.Finding{Severity: integration.SevMedium, Rule: "tls-name-mismatch/" + port, Title: "TLS certificate does not match the hostname"})
	}
	if st.Version < tls.VersionTLS12 {
		t.Findings = append(t.Findings, integration.Finding{Severity: integration.SevMedium, Rule: "tls-legacy/" + port, Title: "Legacy TLS version negotiated"})
	}
	return true
}
