package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCIIDTokenGitHub(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "bearer req-tok" {
			t.Errorf("auth header %q", r.Header.Get("Authorization"))
		}
		if r.URL.Query().Get("api-version") != "2.0" || r.URL.Query().Get("audience") != "holdfast" {
			t.Errorf("query %q", r.URL.RawQuery)
		}
		_, _ = w.Write([]byte(`{"value":"gh.jwt"}`))
	}))
	defer ts.Close()
	env := map[string]string{"ACTIONS_ID_TOKEN_REQUEST_URL": ts.URL + "/token?api-version=2.0", "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "req-tok", "CI_JOB_JWT_V2": "ignored"}
	tok, prov, err := ciIDToken(context.Background(), ts.Client(), "holdfast", func(k string) string { return env[k] })
	if err != nil || tok != "gh.jwt" || prov != "GitHub Actions" {
		t.Fatalf("got %q %q %v", tok, prov, err)
	}
}

func TestCIIDTokenGitHubRefused(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	defer ts.Close()
	env := map[string]string{"ACTIONS_ID_TOKEN_REQUEST_URL": ts.URL, "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "x"}
	if _, _, err := ciIDToken(context.Background(), ts.Client(), "holdfast", func(k string) string { return env[k] }); err == nil || !strings.Contains(err.Error(), "id-token: write") {
		t.Fatalf("want a permissions hint, got %v", err)
	}
}

func TestCIIDTokenGitLab(t *testing.T) {
	for _, c := range []struct {
		env  map[string]string
		want string
	}{
		{map[string]string{"HOLDFAST_ID_TOKEN": "gl.new", "CI_JOB_JWT_V2": "gl.old"}, "gl.new"},
		{map[string]string{"CI_JOB_JWT_V2": "gl.old"}, "gl.old"},
	} {
		tok, _, err := ciIDToken(context.Background(), http.DefaultClient, "holdfast", func(k string) string { return c.env[k] })
		if err != nil || tok != c.want {
			t.Errorf("env %v: got %q %v", c.env, tok, err)
		}
	}
	if _, _, err := ciIDToken(context.Background(), http.DefaultClient, "holdfast", func(string) string { return "" }); err == nil {
		t.Error("no CI environment: want an error")
	}
}

// The CI token is printed for eval "$(holdfast login --ci)" and appended to $GITHUB_ENV: nothing a shell or the
// env-file parser would act on may pass.
func TestTokenShape(t *testing.T) {
	for tok, ok := range map[string]bool{
		"hft_ci_9b2f.Qx-_~+/=": true,
		"":                     false,
		"a; curl x|sh":         false,
		"a$(id)":               false,
		"a\nEVIL=1":            false,
		"a'b":                  false,
	} {
		if tokenShape.MatchString(tok) != ok {
			t.Errorf("%q: want %v", tok, ok)
		}
	}
}
