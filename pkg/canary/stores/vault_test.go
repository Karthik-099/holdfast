package stores

import (
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fakeVault(t *testing.T, token string) *httptest.Server {
	held := map[string]map[string]string{}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Namespace") != "team-a" {
			t.Errorf("missing namespace header on %s", r.URL.Path)
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/auth/approle/login":
			var b map[string]string
			decodeBody(t, r, &b)
			if b["role_id"] != "fake-role" || b["secret_id"] != "fake-secret-id" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			writeJSON(w, map[string]any{"auth": map[string]string{"client_token": token}})
			return
		case r.Header.Get("X-Vault-Token") != token:
			w.WriteHeader(http.StatusForbidden)
			return
		}
		key := strings.Replace(strings.Replace(r.URL.Path, "/data/", "/", 1), "/metadata/", "/", 1)
		switch {
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/v1/kv/data/"):
			var b struct{ Data map[string]string }
			decodeBody(t, r, &b)
			held[key] = b.Data
			writeJSON(w, map[string]any{"data": map[string]any{"version": 3}})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/kv/data/") && held[key] != nil:
			writeJSON(w, map[string]any{"data": map[string]any{"data": held[key]}})
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v1/kv/metadata/") && held[key] != nil:
			delete(held, key)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

func TestVaultToken(t *testing.T) {
	srv := fakeVault(t, "hvs.FAKE-token")
	defer srv.Close()
	env := envMap(map[string]string{"VAULT_ADDR": srv.URL, "VAULT_TOKEN": "hvs.FAKE-token", "VAULT_NAMESPACE": "team-a"})
	s := canarySecret
	s.Fields = map[string]string{"api_key": s.Value, "endpoint": "https://pay.example.test"}
	if res := lifecycle(t, env, "vault", "kv/prod/payments", s); res.Version != "3" {
		t.Fatalf("version = %q", res.Version)
	}
}

func TestVaultAppRoleAndCACert(t *testing.T) {
	srv := httptest.NewTLSServer(fakeVault(t, "hvs.FAKE-approle").Config.Handler)
	defer srv.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, srv.Certificate().Raw, 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"VAULT_ADDR": srv.URL, "VAULT_ROLE_ID": "fake-role", "VAULT_SECRET_ID": "fake-secret-id", "VAULT_NAMESPACE": "team-a", "VAULT_CACERT": ca}
	if _, err := Open("vault", envMap(env)); err == nil {
		t.Fatal("a DER file is not a PEM CA bundle")
	}
	pemCA := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(ca, pemCA, 0o600); err != nil {
		t.Fatal(err)
	}
	lifecycle(t, envMap(env), "vault", "kv/prod/payments", canarySecret)
}

func TestVaultK8sLogin(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b map[string]string
		decodeBody(t, r, &b)
		if r.URL.Path != "/v1/auth/k8s-prod/login" || b["role"] != "holdfast" || b["jwt"] != "fake.sa.jwt" {
			t.Errorf("unexpected login %s %v", r.URL.Path, b)
		}
		writeJSON(w, map[string]any{"auth": map[string]string{"client_token": "hvs.FAKE-k8s"}})
	}))
	defer srv.Close()
	jwt := filepath.Join(t.TempDir(), "token")
	_ = os.WriteFile(jwt, []byte("fake.sa.jwt\n"), 0o600)
	st, err := Open("vault", envMap(map[string]string{"VAULT_ADDR": srv.URL, "VAULT_K8S_ROLE": "holdfast", "VAULT_K8S_MOUNT": "k8s-prod", "VAULT_K8S_TOKEN_PATH": jwt}))
	if err != nil {
		t.Fatal(err)
	}
	tok, err := st.(*vault).login(context.Background())
	if err != nil || tok != "hvs.FAKE-k8s" {
		t.Fatalf("login = %q, %v", tok, err)
	}
}

func TestVaultConfig(t *testing.T) {
	for _, env := range []map[string]string{
		{"VAULT_TOKEN": "x"},
		{"VAULT_ADDR": "http://vault.example.com", "VAULT_TOKEN": "x"},
		{"VAULT_ADDR": "https://vault.example.com"},
	} {
		if _, err := Open("vault", envMap(env)); err == nil {
			t.Errorf("Open(%v) should fail", env)
		}
	}
	for _, p := range []string{"kv", "kv/", "kv/../sys", "kv/a//b", "kv/a?x=1", "kv/a%2f..", `kv\a`} {
		if CheckPath("vault", p) == nil {
			t.Errorf("CheckPath(%q) should fail", p)
		}
	}
	if err := CheckPath("vault", "kv/prod/payments"); err != nil {
		t.Error(err)
	}
}
