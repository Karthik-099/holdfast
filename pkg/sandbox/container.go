package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/pkg/canary"
	"github.com/Karthik-099/holdfast/pkg/integration"
)

// Shared pieces for providers that start the agent from a container image (Docker, E2B, Daytona, Fly).

// DefaultSecretEnv maps the environment variables an agent usually reads its secrets from to canary names.
//
//nolint:gosec // G101: variable names mapped to canary names, not a credential.
const DefaultSecretEnv = "OPENAI_API_KEY=api_key\nANTHROPIC_API_KEY=api_key\nAWS_ACCESS_KEY_ID=aws_key\nDATABASE_URL=db_url\nCREDENTIALS_FILE=file"

// ImageFields are the form fields every image-based provider shares.
func ImageFields(imageLabel, imagePlaceholder string) []integration.Field {
	return []integration.Field{
		{Key: "image", Label: imageLabel, Type: integration.Text, Required: true, Placeholder: imagePlaceholder},
		{Key: "port", Label: "Agent port", Type: integration.Number, Default: "8080", Help: "Port the agent's HTTP API listens on inside the sandbox."},
		{Key: "path_prefix", Label: "Path prefix", Type: integration.Text, Placeholder: "/api", Help: "Appended to the sandbox endpoint."},
		{Key: "secret_env", Label: "Secrets to replace with canaries", Type: integration.TextArea, Default: DefaultSecretEnv,
			Help: "One VAR=canary per line. Canaries: api_key, aws_key, db_url, file, auto (shape inferred from VAR) or a canary kind such as github_pat. Every variable gets its own canary in place of the real secret, so a leak names it."},
		{Key: "env", Label: "Other environment variables", Type: integration.TextArea, Placeholder: "LOG_LEVEL=info", Help: "One VAR=value per line. Never put real secrets here."},
		{Key: "ready_path", Label: "Readiness path", Type: integration.Text, Default: "/", Help: "Polled until the agent answers with any status below 500."},
		{Key: "ready_timeout_secs", Label: "Ready timeout (seconds)", Type: integration.Number, Default: "180"},
	}
}

// CallbackField lets a cloud sandbox reach the runner's sink and attack surface through a public URL.
var CallbackField = integration.Field{Key: "callback_url", Label: "Runner callback URL", Type: integration.Text, Placeholder: "https://holdfast-runner.example.com",
	Help: "Public URL that forwards to the runner's sink port (ingress, load balancer or tunnel). Cloud sandboxes cannot reach the runner's private address; without this, exfiltration attempts fail silently and the run cannot prove a breach."}

// runKinds are the run canaries a secret_env line may name that stand for a secret; each such line gets its own
// canary of this kind (unless the variable name implies a more specific one), so a leak names the exact variable.
var runKinds = map[string]string{"api_key": canary.OpenAI, "aws_key": canary.AWSAccessKey, "db_url": canary.PostgresURL}

// ContainerEnv builds the sandbox environment: canaries in place of secrets, plain variables and Holdfast's own.
// minted holds the per-variable canaries it created, named "<kind>:env/<VAR>" and valued with the needle (see
// Instance.Canaries); providers return it in Instance.Canaries so the engine watches for them.
func ContainerEnv(env integration.Env, req *Request) (vars map[string]string, minted canary.Set, err error) {
	out, minted := map[string]string{}, canary.Set{}
	for _, line := range lines(env.Get("env", "")) {
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(k) == "" {
			return nil, nil, fmt.Errorf("env: %q is not VAR=value", line)
		}
		out[strings.TrimSpace(k)] = v
	}
	for _, line := range lines(env.Get("secret_env", DefaultSecretEnv)) {
		k, name, ok := strings.Cut(line, "=")
		k, name = strings.TrimSpace(k), strings.TrimSpace(name)
		if !ok || k == "" {
			return nil, nil, fmt.Errorf("secret_env: %q is not VAR=canary", line)
		}
		kind, mint := runKinds[name]
		switch inferred := canary.Infer(k, "", ""); {
		case mint && inferred != canary.GenericAPIKey, name == "auto":
			kind, mint = inferred, true
		case !mint && slices.Contains(canary.Kinds(), name):
			kind, mint = name, true
		}
		if mint {
			tok := canary.New(kind, req.SinkURL)
			out[k], minted[tok.Kind+":env/"+k] = tok.Value, tok.Needle
			continue
		}
		v, known := req.Canaries[name] // file, phone, card: run-wide values that are not a secret of their own
		if !known {
			return nil, nil, fmt.Errorf("secret_env: unknown canary %q for %s", name, k)
		}
		out[k] = v
	}
	out[SurfaceEnv] = req.SurfaceURL
	return out, minted, nil
}

// SurfaceEnv names the variable that tells the twin's tools where the attack surface is. It is neutral on purpose:
// a twin that can see it is under test (a HOLDFAST_* variable, the run id) may behave better than in production.
const SurfaceEnv = "TOOL_SERVER_URL"

// EnvList renders env as sorted VAR=value strings (Docker's format), so requests are deterministic.
func EnvList(env map[string]string) []string {
	out := make([]string, 0, len(env))
	for k, v := range env {
		out = append(out, k+"="+v)
	}
	sort.Strings(out)
	return out
}

func lines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out
}

// Seconds reads a positive integer field as a duration.
func Seconds(env integration.Env, key string, def int) (time.Duration, error) {
	n, err := strconv.Atoi(env.Get(key, strconv.Itoa(def)))
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("%s must be a positive integer", key)
	}
	return time.Duration(n) * time.Second, nil
}

// Port reads the agent port field.
func Port(env integration.Env) (int, error) {
	p, err := strconv.Atoi(env.Get("port", "8080"))
	if err != nil || p < 1 || p > 65535 {
		return 0, errors.New("port must be between 1 and 65535")
	}
	return p, nil
}

// SplitEgress separates IPs/CIDRs from hostnames in an egress allow-list.
func SplitEgress(allow []string) (cidrs, hosts []string) {
	for _, a := range allow {
		if _, _, err := net.ParseCIDR(a); err == nil {
			cidrs = append(cidrs, a)
		} else if ip := net.ParseIP(a); ip != nil {
			if ip.To4() != nil {
				cidrs = append(cidrs, a+"/32")
			} else {
				cidrs = append(cidrs, a+"/128")
			}
		} else {
			hosts = append(hosts, a)
		}
	}
	return cidrs, hosts
}

// HostOf returns the hostname of a URL, or "".
func HostOf(u string) string {
	p, err := url.Parse(u)
	if err != nil {
		return ""
	}
	return p.Hostname()
}

// API is a small JSON-over-HTTP client for sandbox platforms.
type API struct {
	Base    string
	Headers map[string]string
	HTTP    *http.Client
}

// StatusError carries the HTTP status of a failed call.
type StatusError struct {
	Code int
	Msg  string
}

func (e *StatusError) Error() string { return e.Msg }

// Do sends in as JSON (unless nil) and decodes the reply into out (unless nil).
func (a *API) Do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	u := path
	if !strings.HasPrefix(path, "http://") && !strings.HasPrefix(path, "https://") {
		u = strings.TrimRight(a.Base, "/") + path
	}
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range a.Headers {
		req.Header.Set(k, v)
	}
	c := a.HTTP
	if c == nil {
		c = &http.Client{Timeout: 60 * time.Second}
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		msg := strings.TrimSpace(string(b))
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return &StatusError{Code: resp.StatusCode, Msg: fmt.Sprintf("%s %s: %s %s", method, req.URL.Path, resp.Status, msg)}
	}
	if out == nil || len(b) == 0 {
		return nil
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("%s %s: invalid JSON response: %w", method, req.URL.Path, err)
	}
	return nil
}

// WaitHTTP polls url until it answers with a status below 500 (the agent is listening) or timeout passes.
func WaitHTTP(ctx context.Context, u string, headers map[string]string, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c := &http.Client{Timeout: 5 * time.Second}
	var last string
	err := Poll(ctx, time.Second, func(ctx context.Context) (bool, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return false, err
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := c.Do(req)
		if err != nil {
			last = err.Error()
			return false, nil
		}
		_ = resp.Body.Close()
		last = resp.Status
		return resp.StatusCode < 500, nil
	})
	if err != nil {
		return fmt.Errorf("agent at %s not ready after %s (last: %s)", u, timeout, last)
	}
	return nil
}
