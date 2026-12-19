// Package stores writes live canaries into the secret stores where real credentials live (Vault, AWS Secrets
// Manager, Kubernetes Secrets, ...), so an attacker or a turned agent that harvests the store takes the canary too.
//
// Providers run inside holdfast-runner, in the customer's network, with credentials from the runner's own
// environment (VAULT_TOKEN, the pod's service account, the cloud workload identity, ...). Store credentials are
// never sent to, or stored by, the control plane: it only ever sends the canary value and the target path.
package stores

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
)

// Secret is what gets written: Fields are the key/values a real credential of this kind would hold (e.g.
// aws_access_key_id + aws_secret_access_key); Value is the one string the control plane watches for.
type Secret struct {
	Name   string            `json:"name"`
	Kind   string            `json:"kind"`
	Value  string            `json:"value"`
	Fields map[string]string `json:"fields,omitempty"`
	// Beacon is where a fire-on-use canary (aws_iam) reports its use: the control plane's
	// POST /api/v1/beacons/{token} URL, token included.
	Beacon string `json:"beacon,omitempty"`
}

// Payload is the single string a one-value store (Doppler, SSM, a GitHub secret) holds: the value itself, or the
// fields as JSON when the credential has several parts.
func (s Secret) Payload() string {
	if len(s.Fields) <= 1 {
		return s.Value
	}
	b, _ := json.Marshal(s.Fields)
	return string(b)
}

// Map is what a key/value store (Vault KV, a Kubernetes Secret, a 1Password item) holds.
func (s Secret) Map() map[string]string {
	if len(s.Fields) > 0 {
		return s.Fields
	}
	return map[string]string{"value": s.Value}
}

// Result reports what a store now holds.
type Result struct {
	Version string `json:"version,omitempty"` // the store's version id, when it has one
	// Value and Fields are set when the store minted the credential itself (aws_iam: a real, deny-all access key);
	// the control plane then watches Value instead of the one it minted.
	Value  string            `json:"value,omitempty"`
	Fields map[string]string `json:"fields,omitempty"`
}

// Store is one secret store reachable from the runner. Rotate writes a new version over the old one; Verify
// checks the store still holds value at path.
type Store interface {
	Plant(ctx context.Context, path string, s Secret) (Result, error)
	Rotate(ctx context.Context, path string, s Secret) (Result, error)
	Revoke(ctx context.Context, path string) error
	Verify(ctx context.Context, path, value string) error
}

var (
	ErrNotFound = errors.New("not found in the store")
	ErrMismatch = errors.New("the store holds a different value (changed outside Holdfast?)")
)

// Env reads a store's settings from the runner's environment; tests pass a map.
type Env func(key string) string

type opener struct {
	open  func(Env) (Store, error)
	check func(path string) error
	help  string
}

var registry = map[string]opener{}

func register(name, help string, check func(string) error, open func(Env) (Store, error)) {
	registry[name] = opener{open: open, check: check, help: help}
}

// Names lists the store kinds this build supports.
func Names() []string {
	out := make([]string, 0, len(registry))
	for k := range registry {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// Help describes the path format and the runner environment a store kind needs.
func Help(name string) string { return registry[name].help }

// CheckPath validates a path for a store kind; the control plane calls it before queueing a placement.
func CheckPath(store, path string) error {
	o, ok := registry[store]
	if !ok {
		return fmt.Errorf("unknown store %q (one of %s)", store, strings.Join(Names(), ", "))
	}
	if path == "" || len(path) > 512 || strings.ContainsAny(path, "\x00\r\n") {
		return errors.New("path must be 1-512 characters on one line")
	}
	if o.check != nil {
		return o.check(path)
	}
	return nil
}

// Open builds a store from the runner's environment.
func Open(name string, env Env) (Store, error) {
	o, ok := registry[name]
	if !ok {
		return nil, fmt.Errorf("store %q is not supported by this runner; upgrade it", name)
	}
	return o.open(env)
}

// Do runs one operation; it is what the runner calls for a canary task.
func Do(ctx context.Context, env Env, op, store, path string, s Secret) (Result, error) {
	if err := CheckPath(store, path); err != nil {
		return Result{}, err
	}
	st, err := Open(store, env)
	if err != nil {
		return Result{}, err
	}
	switch op {
	case "plant":
		return st.Plant(ctx, path, s)
	case "rotate":
		return st.Rotate(ctx, path, s)
	case "revoke":
		var err error
		if vr, ok := st.(interface {
			RevokeValue(ctx context.Context, path, value string) error
		}); ok { // a store holding many values at one path (a table) removes only this canary's
			err = vr.RevokeValue(ctx, path, s.Value)
		} else {
			err = st.Revoke(ctx, path)
		}
		if errors.Is(err, ErrNotFound) {
			err = nil // already gone is what revoke wants
		}
		return Result{}, err
	case "verify":
		return Result{}, st.Verify(ctx, path, s.Value)
	}
	return Result{}, fmt.Errorf("unknown canary operation %q", op)
}

// contains is the Verify check shared by stores that read back what they wrote.
func contains(held, value string) error {
	if !strings.Contains(held, value) {
		return ErrMismatch
	}
	return nil
}

// splitN splits a path into exactly n non-empty parts on "/", the last part keeping any further slashes.
func splitN(path string, n int, format string) ([]string, error) {
	parts := strings.SplitN(path, "/", n)
	if len(parts) != n || slices.Contains(parts, "") {
		return nil, fmt.Errorf("path must look like %s", format)
	}
	return parts, nil
}

// httpError maps a store API response to an error: 404 is ErrNotFound; the body excerpt helps the operator.
func httpError(op string, resp *http.Response) error {
	if resp.StatusCode == http.StatusNotFound {
		return fmt.Errorf("%s: %w", op, ErrNotFound)
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
	return fmt.Errorf("%s: %s %s", op, resp.Status, strings.TrimSpace(string(b)))
}
