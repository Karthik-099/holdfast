package stores

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDoppler(t *testing.T) {
	held := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer dp.st.FAKE0001" {
			t.Errorf("auth = %q", r.Header.Get("Authorization"))
		}
		q := r.URL.Query()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v3/configs/config/secrets":
			var b struct {
				Project, Config string
				Secrets         map[string]string
			}
			decodeBody(t, r, &b)
			if b.Project != "payments" || b.Config != "prd" {
				t.Errorf("bad body %+v", b)
			}
			for k, v := range b.Secrets {
				held[k] = v
			}
			writeJSON(w, map[string]any{"secrets": map[string]any{}})
			return
		case r.URL.Path == "/v3/configs/config/secret" && (q.Get("project") != "payments" || q.Get("config") != "prd"):
			t.Errorf("bad query %s", r.URL.RawQuery)
		case r.Method == http.MethodGet && r.URL.Path == "/v3/configs/config/secret" && held[q.Get("name")] != "":
			writeJSON(w, map[string]any{"name": q.Get("name"), "value": map[string]string{"raw": held[q.Get("name")]}})
			return
		case r.Method == http.MethodDelete && r.URL.Path == "/v3/configs/config/secret" && held[q.Get("name")] != "":
			delete(held, q.Get("name"))
			writeJSON(w, map[string]bool{"success": true})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	env := envMap(map[string]string{"DOPPLER_TOKEN": "dp.st.FAKE0001", "DOPPLER_API_URL": srv.URL})
	lifecycle(t, env, "doppler", "payments/prd/PAYMENTS_API_KEY", canarySecret)
	for _, p := range []string{"payments/prd", "payments/prd/lower", "../prd/X", "payments/prd/A/B"} {
		if CheckPath("doppler", p) == nil {
			t.Errorf("CheckPath(%q) should fail", p)
		}
	}
}
