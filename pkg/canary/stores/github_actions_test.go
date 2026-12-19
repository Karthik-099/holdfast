package stores

import (
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/crypto/nacl/box"
)

func TestGitHubActions(t *testing.T) {
	pub, priv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	held := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer ghp_FAKEtoken0001" || r.Header.Get("Accept") != "application/vnd.github+json" ||
			r.Header.Get("X-GitHub-Api-Version") != "2022-11-28" {
			t.Errorf("bad headers on %s %s", r.Method, r.URL.Path)
		}
		p := strings.TrimPrefix(r.URL.Path, "/api/v3")
		if !strings.HasPrefix(p, "/repos/acme-fake/payments/actions/secrets") && !strings.HasPrefix(p, "/orgs/acme-fake/actions/secrets") {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		switch {
		case strings.HasSuffix(p, "/public-key"):
			writeJSON(w, map[string]string{"key_id": "568250167242549743", "key": base64.StdEncoding.EncodeToString(pub[:])})
			return
		case r.Method == http.MethodPut:
			var b map[string]string
			decodeBody(t, r, &b)
			if b["key_id"] != "568250167242549743" || (strings.HasPrefix(p, "/orgs/") != (b["visibility"] == "private")) {
				t.Errorf("bad PUT body %v", b)
			}
			sealed, _ := base64.StdEncoding.DecodeString(b["encrypted_value"])
			plain, ok := box.OpenAnonymous(nil, sealed, pub, priv)
			if !ok || string(plain) != canarySecret.Value {
				t.Error("sealed value does not decrypt to the canary")
			}
			held[p] = string(plain)
			w.WriteHeader(http.StatusCreated)
			return
		case r.Method == http.MethodGet && held[p] != "":
			writeJSON(w, map[string]string{"name": "PAYMENTS_API_KEY"})
			return
		case r.Method == http.MethodDelete && held[p] != "":
			delete(held, p)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	env := envMap(map[string]string{"GITHUB_TOKEN": "ghp_FAKEtoken0001", "GITHUB_API_URL": srv.URL + "/api/v3"})
	lifecycle(t, env, "github_actions", "acme-fake/payments/PAYMENTS_API_KEY", canarySecret)
	lifecycle(t, env, "github_actions", "org/acme-fake/PAYMENTS_API_KEY", canarySecret)
	for _, p := range []string{"acme/payments/lower", "acme/payments/GITHUB_TOKEN", "acme/../X", "acme/payments/1KEY", "acme/payments"} {
		if CheckPath("github_actions", p) == nil {
			t.Errorf("CheckPath(%q) should fail", p)
		}
	}
	if _, err := Open("github_actions", envMap(nil)); err == nil {
		t.Error("GITHUB_TOKEN is required")
	}
}
