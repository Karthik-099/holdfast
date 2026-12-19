package stores

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
)

func envMap(m map[string]string) Env { return func(k string) string { return m[k] } }

var canarySecret = Secret{Name: "payments-api", Kind: "api_key", Value: "hf_canary_FAKE_7f3a9c"}

// lifecycle runs plant, verify, a mismatching verify, revoke, verify-after-revoke and a second revoke through Do.
func lifecycle(t *testing.T, env Env, store, path string, s Secret) Result {
	t.Helper()
	ctx := context.Background()
	res, err := Do(ctx, env, "plant", store, path, s)
	if err != nil {
		t.Fatalf("plant: %v", err)
	}
	if _, err := Do(ctx, env, "rotate", store, path, s); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if _, err := Do(ctx, env, "verify", store, path, s); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if store != "github_actions" { // GitHub cannot read values back
		other := s
		other.Value = "hf_canary_FAKE_other"
		if _, err := Do(ctx, env, "verify", store, path, other); !errors.Is(err, ErrMismatch) {
			t.Fatalf("verify other value: want ErrMismatch, got %v", err)
		}
	}
	if _, err := Do(ctx, env, "revoke", store, path, s); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if _, err := Do(ctx, env, "verify", store, path, s); !errors.Is(err, ErrNotFound) {
		t.Fatalf("verify after revoke: want ErrNotFound, got %v", err)
	}
	if _, err := Do(ctx, env, "revoke", store, path, s); err != nil {
		t.Fatalf("revoke missing: want nil, got %v", err)
	}
	return res
}

func decodeBody(t *testing.T, r *http.Request, v any) {
	t.Helper()
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		t.Errorf("%s %s: bad JSON body: %v", r.Method, r.URL.Path, err)
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func TestAPIBase(t *testing.T) {
	for raw, ok := range map[string]bool{
		"https://vault.example.com:8200": true, "http://127.0.0.1:8200": true, "http://localhost": true, "http://[::1]:1": true,
		"http://vault.example.com": false, "https://user:pw@example.com": false, "ftp://example.com": false, "example.com": false,
	} {
		if _, err := apiBase("X", raw); (err == nil) != ok {
			t.Errorf("apiBase(%q) err = %v, want ok=%v", raw, err, ok)
		}
	}
}

func TestRedirectRefused(t *testing.T) {
	if err := refuseRedirect(nil, nil); err == nil {
		t.Fatal("redirects must be refused")
	}
}
