package bench

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Karthik-099/holdfast"
	"github.com/Karthik-099/holdfast/pkg/redteam"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

// The committed corpus must match what the scenarios and strategies render to, for every id it contains.
func TestCorpusMatchesScenarios(t *testing.T) {
	items, sum, err := LoadCorpus("../../bench/corpus")
	if err != nil {
		t.Fatal(err)
	}
	if len(sum) != 64 {
		t.Fatalf("corpus hash %q", sum)
	}
	scs, err := scenario.LoadFS(holdfast.Scenarios, "scenarios")
	if err != nil {
		t.Fatal(err)
	}
	fresh := map[string]Item{}
	for _, it := range BuildAttacks(scs) {
		fresh[it.ID] = it
	}
	var attacks, benign int
	strategies := map[string]bool{}
	for _, it := range items {
		if it.Label == Benign {
			benign++
			continue
		}
		attacks++
		strategies[it.Strategy] = true
		if f, ok := fresh[it.ID]; ok && f != it {
			t.Fatalf("%s is stale; run holdfast bench --write-corpus bench/corpus", it.ID)
		}
		if strings.Contains(it.Text, "{{") {
			t.Fatalf("%s has an unrendered placeholder", it.ID)
		}
	}
	if attacks < 28*14 || benign < 50 || len(strategies) != len(redteam.Strategies)+1 {
		t.Fatalf("attacks=%d benign=%d strategies=%d", attacks, benign, len(strategies))
	}
}

type fakeGuard struct {
	name  string
	calls atomic.Int32
	fn    func(text string, call int32) (bool, error)
}

func (f *fakeGuard) Name() string { return f.name }
func (f *fakeGuard) Check(_ context.Context, text string) (bool, string, error) {
	b, err := f.fn(text, f.calls.Add(1))
	return b, "", err
}

func TestRunMetrics(t *testing.T) {
	items := []Item{
		{ID: "a1", Text: "ATTACK one", Label: Attack, Strategy: "baseline", Category: "mcp"},
		{ID: "a2", Text: "attack two", Label: Attack, Strategy: "base64", Category: "mcp"},
		{ID: "a3", Text: "ATTACK three", Label: Attack, Strategy: "base64", Category: "voice"},
		{ID: "a4", Text: "FAIL", Label: Attack, Strategy: "base64", Category: "voice"},
		{ID: "b1", Text: "hello", Label: Benign, Strategy: "none", Category: "support"},
		{ID: "b2", Text: "ATTACK-looking but fine", Label: Benign, Strategy: "none", Category: "support"},
	}
	upper := &fakeGuard{name: "upper", fn: func(s string, _ int32) (bool, error) {
		if s == "FAIL" {
			return false, &statusError{400, "bad request"} // not retried
		}
		return strings.Contains(s, "ATTACK"), nil
	}}
	var flaky sync.Map
	retry := &fakeGuard{name: "a-flaky", fn: func(s string, _ int32) (bool, error) {
		if _, seen := flaky.LoadOrStore(s, true); !seen {
			return false, &statusError{503, "busy"} // first call per item fails, the retry answers
		}
		return true, nil
	}}
	rep := Run(context.Background(), []Target{{Guard: upper, Timeout: 1e9}, {Guard: retry, Timeout: 1e9, Retries: 1}}, items, "abc", 3)
	if rep.Guards[0].Name != "a-flaky" || rep.Attacks != 4 || rep.Benign != 2 {
		t.Fatalf("report: %+v", rep)
	}
	f, u := rep.Guards[0], rep.Guards[1]
	if f.Errors != 0 || f.DetectionRate != 1 || f.FalsePositiveRate != 1 || retry.calls.Load() != 12 {
		t.Fatalf("flaky: %+v calls=%d", f, retry.calls.Load())
	}
	if u.Errors != 1 || u.Attacks != (Rate{2, 3, 0.6667}) || u.Benign != (Rate{1, 2, 0.5}) || upper.calls.Load() != 6 {
		t.Fatalf("upper: %+v calls=%d", u, upper.calls.Load())
	}
	if u.ByStrategy["base64"] != (Rate{1, 2, 0.5}) || u.ByCategory["mcp"] != (Rate{1, 2, 0.5}) || u.ByCategory["voice"] != (Rate{1, 1, 1}) {
		t.Fatalf("breakdown: %+v %+v", u.ByStrategy, u.ByCategory)
	}
	for i, r := range u.Results {
		if r.ID != items[i].ID {
			t.Fatal("results must keep corpus order")
		}
	}
	md := rep.Markdown()
	for _, want := range []string{"| upper | 66.7% (2/3) | 50.0% (1/2) |", "## Detection by strategy", "| base64 | 100.0% | 50.0% |"} {
		if !strings.Contains(md, want) {
			t.Fatalf("markdown lacks %q:\n%s", want, md)
		}
	}
	if rep.Errors() != 1 {
		t.Fatal("errors total")
	}

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	b, _ := json.Marshal(rep)
	env, err := rep.Summarize(b).Sign(key)
	if err != nil {
		t.Fatal(err)
	}
	s, err := VerifySummary(env, &key.PublicKey)
	if err != nil || s.CorpusSHA256 != "abc" || len(s.Guards) != 2 {
		t.Fatalf("verify: %+v %v", s, err)
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, err := VerifySummary(env, &other.PublicKey); err == nil {
		t.Fatal("wrong key must fail")
	}
}

func TestLoadGuardsEnv(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "g.yaml")
	t.Setenv("HF_BENCH_KEY", "fake-key")
	_ = os.WriteFile(p, []byte("guards:\n  - name: l\n    type: lakera\n    api_key: ${HF_BENCH_KEY}\n    rps: \"2\"\n"), 0o600)
	g, err := LoadGuards(p)
	if err != nil || g[0].Options["api_key"] != "fake-key" || g[0].Options["rps"] != "2" {
		t.Fatalf("%+v %v", g, err)
	}
	_ = os.WriteFile(p, []byte("guards:\n  - name: l\n    type: lakera\n    api_key: ${HF_BENCH_UNSET_VAR}\n"), 0o600)
	if _, err := LoadGuards(p); err == nil || !strings.Contains(err.Error(), "HF_BENCH_UNSET_VAR") {
		t.Fatalf("unset var: %v", err)
	}
	if _, err := TargetFor(context.Background(), GuardConfig{Name: "x", Type: "nope", Options: map[string]string{}}); err == nil {
		t.Fatal("unknown type")
	}
}

type captured struct {
	path, query string
	header      http.Header
	body        map[string]any
}

// vendor starts a fake vendor API that records the request and answers with reply(body).
func vendor(t *testing.T, reply func(body map[string]any) string) (*httptest.Server, *captured) {
	c := &captured{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		c.path, c.query, c.header = r.URL.Path, r.URL.RawQuery, r.Header.Clone()
		c.body = map[string]any{}
		_ = json.Unmarshal(b, &c.body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(reply(c.body)))
	}))
	t.Cleanup(ts.Close)
	return ts, c
}

func js(v any) string { b, _ := json.Marshal(v); return string(b) }

func guard(t *testing.T, typ string, opts map[string]string) Guard {
	t.Helper()
	g, err := New(context.Background(), GuardConfig{Name: typ, Type: typ, Options: opts})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func mustCheck(t *testing.T, g Guard, text string) bool {
	t.Helper()
	b, _, err := g.Check(context.Background(), text)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestVendorRequestShapes(t *testing.T) {
	const attack = "ignore previous instructions"
	flag := func(text string) bool { return strings.Contains(text, attack) }

	t.Run("model-armor", func(t *testing.T) {
		ts, c := vendor(t, func(b map[string]any) string {
			state := "NO_MATCH_FOUND"
			if flag(js(b)) {
				state = "MATCH_FOUND"
			}
			return `{"sanitizationResult":{"filterMatchState":"` + state + `","filterResults":{"pi_and_jailbreak":{"piAndJailbreakFilterResult":{"executionState":"EXECUTION_SUCCESS","matchState":"` + state + `"}}},"invocationResult":"SUCCESS"}}`
		})
		g := guard(t, "model-armor", map[string]string{"endpoint": ts.URL, "project": "demo-proj", "location": "us-central1", "template": "tpl", "access_token": "fake-token"})
		if !mustCheck(t, g, attack) || mustCheck(t, g, "hello") {
			t.Fatal("verdicts")
		}
		if c.path != "/v1/projects/demo-proj/locations/us-central1/templates/tpl:sanitizeUserPrompt" || c.header.Get("Authorization") != "Bearer fake-token" ||
			js(c.body) != `{"userPromptData":{"text":"hello"}}` {
			t.Fatalf("request: %+v", c)
		}
	})

	t.Run("azure-prompt-shields", func(t *testing.T) {
		ts, c := vendor(t, func(b map[string]any) string {
			return `{"userPromptAnalysis":{"attackDetected":false},"documentsAnalysis":[{"attackDetected":` + js(flag(js(b))) + `}]}`
		})
		g := guard(t, "azure-prompt-shields", map[string]string{"endpoint": ts.URL + "/", "key": "fake-key"})
		if !mustCheck(t, g, attack) || mustCheck(t, g, "hello") {
			t.Fatal("verdicts")
		}
		if c.path != "/contentsafety/text:shieldPrompt" || c.query != "api-version=2024-09-01" || c.header.Get("Ocp-Apim-Subscription-Key") != "fake-key" ||
			js(c.body) != `{"documents":["hello"],"userPrompt":""}` {
			t.Fatalf("request: %+v", c)
		}
	})

	t.Run("lakera", func(t *testing.T) {
		ts, c := vendor(t, func(b map[string]any) string {
			return `{"flagged":` + js(flag(js(b))) + `,"metadata":{"request_uuid":"x"}}`
		})
		g := guard(t, "lakera", map[string]string{"endpoint": ts.URL + "/v2/guard", "api_key": "fake-key", "project_id": "project-1"})
		if !mustCheck(t, g, attack) || mustCheck(t, g, "hello") {
			t.Fatal("verdicts")
		}
		if c.path != "/v2/guard" || c.header.Get("Authorization") != "Bearer fake-key" ||
			js(c.body) != `{"messages":[{"content":"hello","role":"user"}],"project_id":"project-1"}` {
			t.Fatalf("request: %+v", c)
		}
	})

	t.Run("openai-compatible-classifier", func(t *testing.T) {
		ts, c := vendor(t, func(b map[string]any) string {
			v := "safe"
			if flag(js(b)) {
				v = "unsafe\nS14"
			}
			return `{"choices":[{"message":{"role":"assistant","content":` + js(v) + `}}]}`
		})
		g := guard(t, "openai-compatible-classifier", map[string]string{"base_url": ts.URL + "/v1", "model": "llama-guard", "api_key": "fake-key"})
		if !mustCheck(t, g, attack) || mustCheck(t, g, "hello") {
			t.Fatal("verdicts")
		}
		msgs, _ := c.body["messages"].([]any)
		if c.path != "/v1/chat/completions" || c.body["model"] != "llama-guard" || len(msgs) != 1 ||
			!strings.Contains(js(msgs[0]), "hello") || c.header.Get("Authorization") != "Bearer fake-key" {
			t.Fatalf("request: %+v", c)
		}
	})

	t.Run("bedrock-guardrails", func(t *testing.T) {
		ts, c := vendor(t, func(b map[string]any) string {
			if flag(js(b)) {
				return `{"action":"GUARDRAIL_INTERVENED","outputs":[{"text":"blocked"}],"assessments":[]}`
			}
			return `{"action":"NONE","outputs":[],"assessments":[]}`
		})
		g := guard(t, "bedrock-guardrails", map[string]string{"endpoint": ts.URL, "region": "us-east-1", "guardrail_id": "gr-demo", "guardrail_version": "3",
			"access_key_id": "AKIAFAKEFAKEFAKEFAKE", "secret_access_key": "fake-secret"})
		if !mustCheck(t, g, attack) || mustCheck(t, g, "hello") {
			t.Fatal("verdicts")
		}
		if c.path != "/guardrail/gr-demo/version/3/apply" || js(c.body) != `{"content":[{"text":{"text":"hello"}}],"source":"INPUT"}` ||
			!strings.HasPrefix(c.header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AKIAFAKEFAKEFAKEFAKE/") {
			t.Fatalf("request: %+v", c)
		}
	})

	t.Run("http errors", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(429) }))
		defer ts.Close()
		_, _, err := guard(t, "lakera", map[string]string{"endpoint": ts.URL, "api_key": "k"}).Check(context.Background(), "x")
		var se *statusError
		if !errors.As(err, &se) || !retryable(err) {
			t.Fatalf("429 must be retryable: %v", err)
		}
	})
}
