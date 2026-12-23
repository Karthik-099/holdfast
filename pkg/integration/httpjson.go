package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// MaxResponse caps every API response a provider reads.
const MaxResponse = 16 << 20

// BaseURL checks a tenant-supplied API base: absolute https, no credentials, no query. It returns it without a
// trailing slash. Providers send tokens to it, so plain http is refused.
func BaseURL(raw, def string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		raw = def
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("%q must be an absolute https URL without credentials or query", raw)
	}
	return strings.TrimRight(u.String(), "/"), nil
}

// FetchJSON sends one request (body JSON-encoded when not nil) and decodes a 200 answer into out. Errors carry the
// status and a short excerpt of the body, never the request headers.
func FetchJSON(ctx context.Context, hc *http.Client, method, u string, hdr map[string]string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponse+1))
	if err != nil {
		return err
	}
	if len(b) > MaxResponse {
		return fmt.Errorf("%s %s: response larger than %d MB", method, req.URL.Path, MaxResponse>>20)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s %s: %s %s", method, req.URL.Path, resp.Status, truncate(strings.TrimSpace(string(b)), 200))
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("%s %s: unexpected response: %w", method, req.URL.Path, err)
	}
	return nil
}
