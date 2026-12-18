package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/types"
)

var errNotFound = errors.New("not found")

// client calls the Holdfast REST API (/api/v1) with a Bearer API token.
type client struct {
	base  string
	token string
	http  *http.Client
}

func newClient(base, token string) *client {
	return &client{base: strings.TrimRight(base, "/"), token: token, http: &http.Client{Timeout: 60 * time.Second}}
}

// do sends body as JSON (when non-nil) and decodes the response into out (when non-nil). 404 is errNotFound.
func (c *client) do(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json") // the server refuses other bodies (CSRF guard)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if resp.StatusCode == http.StatusNotFound {
		return errNotFound
	}
	if resp.StatusCode >= 300 {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(b, &e) == nil && e.Error != "" {
			return fmt.Errorf("%s %s: %s: %s", method, path, resp.Status, e.Error)
		}
		return fmt.Errorf("%s %s: %s", method, path, resp.Status)
	}
	if out == nil || len(b) == 0 {
		return nil
	}
	return json.Unmarshal(b, out)
}

// findByID reads a list endpoint and returns the element whose id matches; the API has no GET by id for
// schedules, notifiers, connectors and tripwires.
func findByID[T any](ctx context.Context, c *client, path, id string, getID func(*T) string) (*T, error) {
	var all []T
	if err := c.do(ctx, http.MethodGet, path, nil, &all); err != nil {
		return nil, err
	}
	for i := range all {
		if getID(&all[i]) == id {
			return &all[i], nil
		}
	}
	return nil, errNotFound
}

func esc(s string) string { return url.PathEscape(s) }

// listOf and strings convert between []string and a types.List of strings for Optional+Computed lists.
func listOf(s []string) types.List {
	v, _ := types.ListValueFrom(context.Background(), types.StringType, nonNil(s))
	return v
}

func stringList(ctx context.Context, l types.List) []string {
	out := []string{}
	if !l.IsNull() && !l.IsUnknown() {
		_ = l.ElementsAs(ctx, &out, false)
	}
	return out
}
