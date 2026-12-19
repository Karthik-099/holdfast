package stores

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/oauth2"
)

func TestGCPSecretManager(t *testing.T) {
	const secret = "/v1/projects/fake-project-01/secrets/payments-api-key"
	var held []string
	exists := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fake-gcp-token" {
			t.Errorf("auth = %q", r.Header.Get("Authorization"))
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == secret+":addVersion" && exists:
			var b struct{ Payload struct{ Data string } }
			decodeBody(t, r, &b)
			v, err := base64.StdEncoding.DecodeString(b.Payload.Data)
			if err != nil {
				t.Error(err)
			}
			held = append(held, string(v))
			writeJSON(w, map[string]string{"name": "projects/123456/secrets/payments-api-key/versions/" + string(rune('0'+len(held)))})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/projects/fake-project-01/secrets" && r.URL.Query().Get("secretId") == "payments-api-key":
			var b map[string]map[string]any
			decodeBody(t, r, &b)
			if _, ok := b["replication"]["automatic"]; !ok {
				t.Error("want automatic replication")
			}
			exists = true
			writeJSON(w, map[string]string{"name": "projects/123456/secrets/payments-api-key"})
		case r.Method == http.MethodGet && r.URL.Path == secret+"/versions/latest:access" && exists:
			writeJSON(w, map[string]any{"payload": map[string]string{"data": base64.StdEncoding.EncodeToString([]byte(held[len(held)-1]))}})
		case r.Method == http.MethodDelete && r.URL.Path == secret && exists:
			exists, held = false, nil
			writeJSON(w, map[string]string{})
		default:
			if !strings.HasPrefix(r.URL.Path, secret) {
				t.Errorf("unexpected %s %s", r.Method, r.URL)
			}
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	gcpTokenSource = oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "fake-gcp-token"})
	defer func() { gcpTokenSource = nil }()
	env := envMap(map[string]string{"HOLDFAST_GCP_SECRETMANAGER_URL": srv.URL})
	if res := lifecycle(t, env, "gcp_secretmanager", "fake-project-01/payments-api-key", canarySecret); res.Version != "1" {
		t.Fatalf("version = %q", res.Version)
	}
	for _, p := range []string{"fake-project-01", "Fake/x", "fake-project-01/a.b", "fake-project-01/../x", "fake-project-01/a/b"} {
		if CheckPath("gcp_secretmanager", p) == nil {
			t.Errorf("CheckPath(%q) should fail", p)
		}
	}
}
