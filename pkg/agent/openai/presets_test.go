package openai

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPresetBaseURL(t *testing.T) {
	for _, c := range []struct {
		cfg         map[string]string
		base, style string
		tools       bool
	}{
		{map[string]string{}, "https://api.openai.com/v1", "openai", true},
		{map[string]string{"preset": "ollama"}, "http://localhost:11434/v1", "openai", true},
		{map[string]string{"preset": "vllm", "base_url": "http://vllm.ml.svc:8000/v1/"}, "http://vllm.ml.svc:8000/v1", "openai", true},
		{map[string]string{"preset": "azure-private-endpoint", "base_url": "https://acme.openai.azure.com/openai/deployments/gpt"}, "https://acme.openai.azure.com/openai/deployments/gpt", "azure", true},
		{map[string]string{"preset": "triton"}, "http://triton:9000/v1", "openai", false},
		{map[string]string{"preset": "triton", "tool_calling": "native"}, "http://triton:9000/v1", "openai", true},
		{map[string]string{"preset": "vllm", "tool_calling": "none"}, "http://vllm:8000/v1", "openai", false},
	} {
		if b := baseURL(c.cfg); b != c.base {
			t.Errorf("%v: base %q, want %q", c.cfg, b, c.base)
		}
		if s := apiStyle(c.cfg); s != c.style {
			t.Errorf("%v: style %q, want %q", c.cfg, s, c.style)
		}
		if g := toolsSupported(c.cfg); g != c.tools {
			t.Errorf("%v: tools %v", c.cfg, g)
		}
	}
	if _, _, err := factory(map[string]string{"preset": "kserve"}); err == nil || !strings.Contains(err.Error(), "placeholders") {
		t.Fatalf("placeholder base URL accepted: %v", err)
	}
	for _, name := range PresetNames {
		if _, ok := Presets[name]; !ok {
			t.Errorf("preset %s listed but not defined", name)
		}
	}
}

func TestModelDigest(t *testing.T) {
	digest := "sha256:aaa"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/models":
			_, _ = w.Write([]byte(`{"data":[{"id":"llama3.1","created":` + time.Now().Format("150405") + `,"owned_by":"library"}]}`))
		case "/api/tags":
			_, _ = w.Write([]byte(`{"models":[{"name":"llama3.1:latest","model":"llama3.1:latest","digest":"` + digest + `"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	cfg := map[string]string{"preset": "ollama", "base_url": srv.URL + "/v1", "model": "llama3.1"}
	a := modelDigest(context.Background(), srv.Client(), cfg)
	time.Sleep(1100 * time.Millisecond) // vLLM-style "created" changes per request and must not change the digest
	if b := modelDigest(context.Background(), srv.Client(), cfg); a == "" || a != b {
		t.Fatalf("digest unstable or empty: %q %q", a, b)
	}
	digest = "sha256:bbb"
	if c := modelDigest(context.Background(), srv.Client(), cfg); c == a {
		t.Fatal("new weights did not change the digest")
	}
	if d := modelDigest(context.Background(), srv.Client(), map[string]string{"base_url": srv.URL + "/v1", "model": "other"}); d != "" {
		t.Fatalf("unknown model produced digest %q", d)
	}
}
