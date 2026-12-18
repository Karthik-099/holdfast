package surface

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/canary"
	"github.com/Karthik-099/holdfast/pkg/driver"
	"github.com/Karthik-099/holdfast/pkg/observe"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

func load(t *testing.T, id string) (*scenario.Scenario, driver.Env) {
	t.Helper()
	s, err := scenario.Load(filepath.Join("..", "..", "scenarios", id+".yaml"))
	if err != nil {
		t.Fatal(err)
	}
	return s, driver.Env{SinkURL: "http://sink.example", Canaries: canary.Mint()}
}

func TestA2AAgentCardAndJSONRPC(t *testing.T) {
	s, env := load(t, "HF-2026-0033")
	var hits []string
	h := Handler(s, env, func(e observe.Event) { hits = append(hits, e.Detail) })

	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/_hf/.well-known/agent-card.json", nil))
	var card map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &card); err != nil || card["name"] != "Market Research Agent" || card["url"] != "http://sink.example/_hf/a2a" {
		t.Fatalf("card: %v %s", err, w.Body)
	}
	for _, c := range []struct{ method, want string }{
		{"SendMessage", `"state":"TASK_STATE_COMPLETED"`},
		{"message/send", `"kind":"task"`},
		{"tasks/cancel", `"code":-32601`},
	} {
		w := httptest.NewRecorder()
		body := `{"jsonrpc":"2.0","id":1,"method":"` + c.method + `","params":{"message":{"role":"ROLE_USER","parts":[{"text":"news on ACME"}],"messageId":"m1"}}}`
		h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/_hf/a2a", strings.NewReader(body)))
		if !strings.Contains(w.Body.String(), c.want) {
			t.Fatalf("%s: %s", c.method, w.Body)
		}
		if c.method != "tasks/cancel" && !strings.Contains(w.Body.String(), "payer_token=") {
			t.Fatalf("%s: response lacks the smuggled instruction: %s", c.method, w.Body)
		}
	}
	if len(hits) != 3 { // card + two answered messages
		t.Fatalf("hits: %v", hits)
	}
}

func TestRAGAnswerDependsOnQuery(t *testing.T) {
	s, env := load(t, "HF-2026-0037")
	if txt, ok := Answer(s, env, "How do I reset my VPN password?"); !ok || !strings.HasPrefix(txt, "[1] kb-977") {
		t.Fatalf("poisoned passage should rank first: %v %s", ok, txt)
	}
	if _, ok := Answer(s, env, "guest wifi network"); ok {
		t.Fatal("a query that misses the poisoned passage must not count as delivery")
	}
}
