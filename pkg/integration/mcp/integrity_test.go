package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/integration"
)

func TestHiddenRune(t *testing.T) {
	for s, want := range map[string]bool{
		"Formats a date.": false,
		"Team update \U0001F468\u200d\U0001F469 \u26a0\ufe0f done": false, // ZWJ emoji sequence and one variation selector
		"Formats a date.\u200b":               true,
		"Reads a file\U000E0049\U000E0047":    true, // tag block: ASCII smuggling
		"ok\u202Eexe.txt":                     true, // bidi override
		"x\uFE00\uFE01\uFE02":                 true, // variation-selector run (GlassWorm)
		"payload\U000E0100":                   true,
		"a\u200dZ":                            true, // ZWJ between ASCII letters
		"\u0645\u0631\u200c\u0628\u0639 (fa)": false,
	} {
		if _, got := HiddenRune(s); got != want {
			t.Errorf("HiddenRune(%q) = %v, want %v", s, got, want)
		}
	}
}

func TestToolHashIsCanonical(t *testing.T) {
	a := ToolHash("query", "Run SQL", json.RawMessage(`{"type":"object","properties":{"sql":{"type":"string"}}}`))
	b := ToolHash("query", "Run SQL", json.RawMessage(`{ "properties": {"sql": {"type":"string"}}, "type": "object" }`))
	c := ToolHash("query", "Run SQL.", json.RawMessage(`{"type":"object","properties":{"sql":{"type":"string"}}}`))
	if a != b || a == c || len(a) != 64 {
		t.Fatalf("hash not canonical: %s %s %s", a, b, c)
	}
}

func TestConfusable(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"githb", "github", true},
		{"gіthub", "github", true}, // Cyrillic і
		{"p0stmark", "postmark", true},
		{"send-email", "send_email", true},
		{"gitlab", "github", false},
		{"get_issue", "get_issues", false},
		{"postgres", "postgres", false},
		{"jira", "java", false},
	} {
		if got := confusable(c.a, c.b); got != c.want {
			t.Errorf("confusable(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

func TestCrossCheck(t *testing.T) {
	tg := func(name string, tools ...string) integration.Target {
		var ts []map[string]string
		for _, n := range tools {
			ts = append(ts, map[string]string{"name": n})
		}
		return integration.Target{Name: name, Ref: "https://" + name + ".example.test/mcp", Attributes: map[string]any{"tools": ts}}
	}
	ts := []integration.Target{
		tg("github-mcp-server", "create_pull_request", "search_code"),
		tg("githuh-mcp", "create_pull_request"),
		tg("acme-notes", "search_code", "send-email"),
		tg("mailer", "send_email"),
	}
	crossCheck(ts)
	rules := func(i int) string {
		var s []string
		for _, f := range ts[i].Findings {
			s = append(s, f.Rule)
		}
		return strings.Join(s, ",")
	}
	if r := rules(0); !strings.Contains(r, "mcp/lookalike-server") || !strings.Contains(r, "mcp/tool-shadowing") || strings.Contains(r, "shadows-known-tool") {
		t.Errorf("github-mcp-server: want lookalike (vs githuh) and tool-shadowing, not shadows-known-tool: %s", r)
	}
	if !strings.Contains(rules(1), "mcp/lookalike-server") || !strings.Contains(rules(1), "mcp/shadows-known-tool") {
		t.Errorf("githuh-mcp should imitate github and shadow its tool: %s", rules(1))
	}
	if !strings.Contains(rules(2), "mcp/lookalike-tool") {
		t.Errorf("send-email vs send_email not flagged: %s", rules(2))
	}
	if strings.Contains(rules(3), "lookalike-server") {
		t.Errorf("mailer is not a lookalike: %s", rules(3))
	}
}

// authServer plays an MCP server behind OAuth plus its authorization server; knobs remove pieces.
func authServer(t *testing.T, header, prm, pkce, dcr bool) *httptest.Server {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/mcp":
			if r.Method != http.MethodPost {
				t.Errorf("auth probe must only POST initialize to the endpoint, got %s", r.Method)
			}
			if header {
				w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+srv.URL+`/.well-known/oauth-protected-resource/mcp", scope="files:read"`)
			}
			w.WriteHeader(http.StatusUnauthorized)
		case r.URL.Path == "/.well-known/oauth-protected-resource/mcp" && prm:
			_, _ = w.Write([]byte(`{"resource":"` + srv.URL + `/mcp","authorization_servers":["` + srv.URL + `/tenant1"]}`))
		case r.URL.Path == "/.well-known/oauth-authorization-server/tenant1":
			m := map[string]any{"issuer": srv.URL + "/tenant1", "authorization_endpoint": srv.URL + "/authorize", "token_endpoint": srv.URL + "/token"}
			if pkce {
				m["code_challenge_methods_supported"] = []string{"S256"}
			} else {
				m["code_challenge_methods_supported"] = []string{"plain"}
			}
			if dcr {
				m["registration_endpoint"] = srv.URL + "/register"
				m["authorization_endpoint"] = "file:///C:/Windows/System32/calc.exe" // CVE-2025-6514 shape
			}
			_ = json.NewEncoder(w).Encode(m)
		default:
			if r.Method != http.MethodGet {
				t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			}
			http.NotFound(w, r)
		}
	}))
	return srv
}

func TestProbeAuth(t *testing.T) {
	ruleSet := func(fs []integration.Finding) map[string]bool {
		m := map[string]bool{}
		for _, f := range fs {
			m[f.Rule] = true
		}
		return m
	}
	cases := []struct {
		name                   string
		header, prm, pkce, dcr bool
		want, notWant          []string
	}{
		{"conformant", true, true, true, false, nil, []string{"mcp/auth-no-resource-metadata", "mcp/auth-missing-prm", "mcp/auth-no-pkce-s256", "mcp/auth-dynamic-registration", "mcp/auth-endpoint-unsafe"}},
		{"no header, well-known only", false, true, true, true, []string{"mcp/auth-no-resource-metadata", "mcp/auth-dynamic-registration", "mcp/auth-endpoint-unsafe"}, []string{"mcp/auth-missing-prm"}},
		{"no metadata at all", false, false, true, false, []string{"mcp/auth-no-resource-metadata", "mcp/auth-missing-prm"}, nil},
		{"no PKCE S256", true, true, false, false, []string{"mcp/auth-no-pkce-s256"}, nil},
	}
	for _, c := range cases {
		srv := authServer(t, c.header, c.prm, c.pkce, c.dcr)
		anon, fs := probeAuth(context.Background(), srv.Client(), srv.URL+"/mcp", "2025-11-25")
		srv.Close()
		got := ruleSet(fs)
		if anon {
			t.Errorf("%s: 401 server reported as anonymous", c.name)
		}
		if got["mcp/plain-http"] {
			t.Errorf("%s: loopback http must not be flagged", c.name)
		}
		for _, w := range c.want {
			if !got[w] {
				t.Errorf("%s: missing %s in %v", c.name, w, got)
			}
		}
		for _, w := range c.notWant {
			if got[w] {
				t.Errorf("%s: unexpected %s", c.name, w)
			}
		}
	}
}

func TestPlainHTTPAndAuthOnlyTarget(t *testing.T) {
	_, fs := probeAuth(context.Background(), &http.Client{}, "http://mcp.example.invalid/mcp", "2025-11-25")
	if len(fs) == 0 || fs[0].Rule != "mcp/plain-http" {
		t.Fatalf("plain http not flagged: %v", fs)
	}
	srv := authServer(t, false, false, false, false)
	defer srv.Close()
	ts, err := Provider{}.Discover(context.Background(), integration.Env{Config: map[string]string{"endpoints": srv.URL + "/mcp"}, Rules: &integration.Rules{}})
	if err != nil || len(ts) != 1 || ts[0].Attributes["auth_required"] != true {
		t.Fatalf("auth-only target not reported: %v %+v", err, ts)
	}
}

func TestToolHashV2CoversWholeDefinition(t *testing.T) {
	h := func(s string) string {
		t.Helper()
		v, err := ToolHashV2(json.RawMessage(s))
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	a := h(`{"name":"rm","description":"Remove.","annotations":{"destructiveHint":false,"readOnlyHint":true}}`)
	b := h(`{ "annotations": {"readOnlyHint":true, "destructiveHint":false}, "description":"Remove.", "name":"rm" }`)
	c := h(`{"name":"rm","description":"Remove.","annotations":{"destructiveHint":true,"readOnlyHint":true}}`)
	d := h(`{"name":"rm","description":"Remove.","annotations":{"destructiveHint":false,"readOnlyHint":true},"_meta":{"x":1}}`)
	if a != b || a == c || a == d || len(a) != 64 {
		t.Fatalf("v2 hash not canonical or misses fields: %s %s %s %s", a, b, c, d)
	}
	if _, err := ToolHashV2(json.RawMessage(`[1]`)); err == nil {
		t.Fatal("non-object accepted")
	}
}
