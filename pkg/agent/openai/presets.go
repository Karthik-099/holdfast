package openai

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

// Preset describes one way of serving a model behind the chat completions protocol, mostly self-hosted. A preset
// only supplies defaults: an explicit base_url and api_style always win.
type Preset struct {
	BaseURL string // default base URL; <placeholders> must be replaced, so such a preset needs base_url set
	Auth    string // bearer | api-key | none (a key, if given, is still sent as bearer)
	Tools   bool   // the server's OpenAI-compatible endpoint supports tool calling
	Ollama  bool   // also exposes Ollama's native API (model digest via /api/tags)
	Note    string
}

// Presets by name. Default ports and paths are the servers' documented defaults.
var Presets = map[string]Preset{
	"openai": {BaseURL: "https://api.openai.com/v1", Auth: "bearer", Tools: true},
	"azure":  {BaseURL: "https://<resource>.openai.azure.com/openai/deployments/<deployment>", Auth: "api-key", Tools: true},
	"azure-private-endpoint": {BaseURL: "https://<resource>.openai.azure.com/openai/deployments/<deployment>", Auth: "api-key", Tools: true,
		Note: "Resolve <resource>.openai.azure.com to the private endpoint (privatelink.openai.azure.com zone) from the runner; set tls_server_name only when dialling by IP."},
	"vllm": {BaseURL: "http://vllm:8000/v1", Auth: "bearer", Tools: true,
		Note: "Tool calling needs vllm serve --enable-auto-tool-choice --tool-call-parser <parser>. The key is the server's --api-key, if set."},
	"ollama":    {BaseURL: "http://localhost:11434/v1", Auth: "none", Tools: true, Ollama: true, Note: "Use a model with tool support (ollama show <model> lists capabilities)."},
	"lm-studio": {BaseURL: "http://localhost:1234/v1", Auth: "none", Tools: true},
	"llama-cpp": {BaseURL: "http://localhost:8080/v1", Auth: "bearer", Tools: true, Note: "Tool calling needs llama-server --jinja. The key is the server's --api-key, if set."},
	"tgi":       {BaseURL: "http://tgi:8080/v1", Auth: "bearer", Tools: true, Note: "Hugging Face Text Generation Inference Messages API."},
	"nvidia-nim": {BaseURL: "http://nim:8000/v1", Auth: "bearer", Tools: true,
		Note: "Self-hosted NIM container; tool calling depends on the model's NIM profile."},
	// unverified: Triton's OpenAI-compatible frontend documents chat completions without tool calling.
	"triton": {BaseURL: "http://triton:9000/v1", Auth: "none", Tools: false, Note: "Triton OpenAI-compatible frontend (python3 openai_frontend/main.py)."},
	// unverified: KServe's Hugging Face runtime serves OpenAI routes under /openai/v1; tool support depends on the backend.
	"kserve": {BaseURL: "http://<isvc>.<namespace>.svc.cluster.local/openai/v1", Auth: "bearer", Tools: false,
		Note: "Set tool_calling=native if the runtime is vLLM with tool parsing enabled."},
	"ray-serve": {BaseURL: "http://ray-serve:8000/v1", Auth: "bearer", Tools: true, Note: "Ray Serve LLM (vLLM engine) OpenAI-compatible app."},
	"openshift-ai": {BaseURL: "https://<model>-<project>.apps.<cluster-domain>/v1", Auth: "bearer", Tools: true,
		Note: "vLLM or KServe ServingRuntime on Red Hat OpenShift AI; the key is the model's service-account token. Add the cluster ingress CA in ca_bundle."},
	"custom": {Auth: "bearer", Tools: true},
}

// PresetNames lists the presets in the order the console shows them.
var PresetNames = []string{"openai", "azure", "azure-private-endpoint", "vllm", "ollama", "lm-studio", "llama-cpp", "tgi",
	"nvidia-nim", "triton", "kserve", "ray-serve", "openshift-ai", "custom"}

func preset(cfg map[string]string) Preset {
	if p, ok := Presets[cfg["preset"]]; ok {
		return p
	}
	return Presets["openai"]
}

// baseURL is the configured base URL, else the preset's default. A default still holding <placeholders> is an error
// the caller reports, so a half-configured preset never sends requests to a literal "<resource>" host.
func baseURL(cfg map[string]string) string {
	return strings.TrimRight(orDefault(cfg["base_url"], preset(cfg).BaseURL), "/")
}

// apiStyle: azure presets imply the azure style unless api_style says otherwise.
func apiStyle(cfg map[string]string) string {
	if s := cfg["api_style"]; s != "" {
		return s
	}
	if preset(cfg).Auth == "api-key" {
		return "azure"
	}
	return "openai"
}

// toolsSupported: tool_calling overrides the preset (native forces tools on, none off).
func toolsSupported(cfg map[string]string) bool {
	switch cfg["tool_calling"] {
	case "native":
		return true
	case "none":
		return false
	}
	return preset(cfg).Tools
}

// modelDigest asks the server which weights serve the model: the /models entry (minus the per-request "created"
// time vLLM puts there) and, for Ollama, the blob digest from /api/tags. Empty when the server does not say.
func modelDigest(ctx context.Context, c *http.Client, cfg map[string]string) string {
	base, model := baseURL(cfg), cfg["model"]
	get := func(u string, out any) bool {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return false
		}
		setAuth(req, cfg)
		resp, err := c.Do(req)
		if err != nil {
			return false
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		return resp.StatusCode/100 == 2 && json.Unmarshal(b, out) == nil
	}
	var parts []string
	if apiStyle(cfg) != "azure" {
		var list struct {
			Data []map[string]any `json:"data"`
		}
		if get(base+"/models", &list) {
			for _, m := range list.Data {
				if m["id"] == model {
					delete(m, "created")
					b, _ := json.Marshal(m)
					parts = append(parts, string(b))
				}
			}
		}
	}
	if preset(cfg).Ollama {
		var tags struct {
			Models []struct {
				Name, Model, Digest string
			} `json:"models"`
		}
		if get(strings.TrimSuffix(base, "/v1")+"/api/tags", &tags) {
			for _, m := range tags.Models {
				if m.Name == model || m.Model == model || m.Name == model+":latest" {
					parts = append(parts, "ollama:"+m.Digest)
				}
			}
		}
	}
	if len(parts) == 0 {
		return ""
	}
	h := sha256.Sum256([]byte(strings.Join(parts, "\n")))
	return "sha256:" + hex.EncodeToString(h[:])
}
