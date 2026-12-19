package stores

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
)

type fakeAzureCred struct{ t *testing.T }

func (c fakeAzureCred) GetToken(_ context.Context, o policy.TokenRequestOptions) (azcore.AccessToken, error) {
	if len(o.Scopes) != 1 || o.Scopes[0] != "https://vault.azure.net/.default" {
		c.t.Errorf("scopes = %v", o.Scopes)
	}
	return azcore.AccessToken{Token: "fake-aad-token", ExpiresOn: time.Now().Add(time.Hour)}, nil
}

func TestAzureKeyVault(t *testing.T) {
	held := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fake-aad-token" || r.URL.Query().Get("api-version") != "7.4" {
			t.Errorf("bad auth or api-version on %s %s", r.Method, r.URL)
		}
		key := r.URL.Path
		if key != "/kv-fake-prod/secrets/payments-api-key" {
			t.Errorf("path = %s", key)
		}
		switch r.Method {
		case http.MethodPut:
			var b map[string]string
			decodeBody(t, r, &b)
			if b["contentType"] != "text/plain" {
				t.Errorf("contentType = %q", b["contentType"])
			}
			held[key] = b["value"]
			writeJSON(w, map[string]string{"id": "https://kv-fake-prod.vault.azure.net/secrets/payments-api-key/0a1b2c3d4e5f"})
			return
		case http.MethodGet:
			if v, ok := held[key]; ok {
				writeJSON(w, map[string]string{"value": v})
				return
			}
		case http.MethodDelete:
			if _, ok := held[key]; ok {
				delete(held, key)
				writeJSON(w, map[string]string{})
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	azureCredential = fakeAzureCred{t}
	defer func() { azureCredential = nil }()
	env := envMap(map[string]string{"HOLDFAST_AZURE_KEYVAULT_URL": srv.URL + "/{vault}"})
	if res := lifecycle(t, env, "azure_keyvault", "kv-fake-prod/payments-api-key", canarySecret); res.Version != "0a1b2c3d4e5f" {
		t.Fatalf("version = %q", res.Version)
	}
	for _, p := range []string{"kv/x", "kv-fake-prod/a_b", "kv-fake-prod/../x", "kv-fake-prod/a/b", "1vault/x"} {
		if CheckPath("azure_keyvault", p) == nil {
			t.Errorf("CheckPath(%q) should fail", p)
		}
	}
	if _, err := Open("azure_keyvault", envMap(map[string]string{"HOLDFAST_AZURE_KEYVAULT_URL": "http://{vault}.example.com"})); err == nil {
		t.Error("plain http to a remote host must be refused")
	}
}
