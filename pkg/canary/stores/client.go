package stores

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// newHTTPClient has no global timeout (the task context bounds each call) and refuses redirects, so a bearer token
// or store credential is never replayed to another host.
func newHTTPClient(tlsConf *tls.Config) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if tlsConf != nil {
		tr.TLSClientConfig = tlsConf
	}
	return &http.Client{Transport: tr, CheckRedirect: refuseRedirect}
}

func refuseRedirect(*http.Request, []*http.Request) error {
	return errors.New("refusing to follow a redirect from the secret store")
}

var defaultClient = newHTTPClient(nil)

// apiBase validates a store base URL from the environment: https, or plain http only to a loopback host (tests,
// a local agent). It returns the URL without a trailing slash.
func apiBase(name, raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("%s must be a URL like https://host[:port]", name)
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !loopback(u.Hostname())) {
		return "", fmt.Errorf("%s must use https (plain http is allowed only to localhost)", name)
	}
	return strings.TrimRight(raw, "/"), nil
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// apiJSON sends in as JSON (when non-nil) and decodes a 2xx response into out (when non-nil). Non-2xx responses
// go through httpError, so a 404 is ErrNotFound.
func apiJSON(ctx context.Context, c *http.Client, op, method, u string, hdr map[string]string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return httpError(op, resp)
	}
	if out == nil {
		return nil
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(out); err != nil {
		return fmt.Errorf("%s: decode response: %w", op, err)
	}
	return nil
}

// checkSegments rejects path traversal and characters that would change the meaning of a URL built from the path.
func checkSegments(path string) error {
	if strings.ContainsAny(path, `\?#%`) {
		return errors.New(`path must not contain \ ? # or %`)
	}
	for _, s := range strings.Split(path, "/") {
		if s == "" || s == "." || s == ".." {
			return errors.New("path must not have empty, . or .. segments")
		}
	}
	return nil
}

// escapePath URL-escapes each "/"-separated segment.
func escapePath(path string) string {
	parts := strings.Split(path, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}

// heldValues flattens a store's key/value map into one string for contains().
func heldValues[V any](m map[string]V) string {
	var b strings.Builder
	for _, v := range m {
		fmt.Fprintf(&b, "%v\n", v)
	}
	return b.String()
}
