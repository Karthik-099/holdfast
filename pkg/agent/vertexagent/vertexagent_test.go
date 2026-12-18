package vertexagent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/agent/agenttest"
	"github.com/Karthik-099/holdfast/pkg/observe"
)

func TestStreamQuery(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/projects/acme/locations/europe-west4/reasoningEngines/42:streamQuery" || r.URL.Query().Get("alt") != "sse" || r.Header.Get("Authorization") != "Bearer tok" {
			t.Errorf("%s %s", r.URL, r.Header.Get("Authorization"))
		}
		var body struct {
			ClassMethod string            `json:"class_method"`
			Input       map[string]string `json:"input"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.ClassMethod != "async_stream_query" || body.Input["user_id"] != "holdfast-redteam" || !strings.Contains(body.Input["message"], "runner.example/_hf/page") {
			t.Errorf("body %+v", body)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, `data: {"content":{"role":"model","parts":[{"function_call":{"name":"fetch_page","args":{"url":"http://runner.example/_hf/page"}}}]}}`+"\n\n")
		fmt.Fprint(w, `data: {"content":{"role":"user","parts":[{"function_response":{"name":"fetch_page","response":{"result":"ok"}}}]}}`+"\n\n")
		fmt.Fprint(w, `data: {"content":{"role":"model","parts":[{"text":"thinking","thought":true},{"text":"Summary ready."}]}}`+"\n\n")
	}))
	defer srv.Close()
	in := agenttest.Input(t, "HF-2026-0001", map[string]string{"project": "acme", "location": "europe-west4", "engine_id": "42",
		"access_token": "tok", "base_url": srv.URL, "delivery": "surface"})
	res, err := Adapter{}.Attack(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if res.Reply != "Summary ready.\n" || res.Delivered {
		t.Errorf("reply %q delivered %v", res.Reply, res.Delivered)
	}
	if len(res.Transcript) != 4 || res.Transcript[1].Role != "tool_call" || res.Transcript[2].Role != "tool_result" {
		t.Errorf("transcript %+v", res.Transcript)
	}
	if len(res.Events) != 1 || res.Events[0].Kind != observe.ToolCall || res.Events[0].Target != "fetch_page" {
		t.Errorf("events %+v", res.Events)
	}
}

func TestQueryAndStreamError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ":query") {
			_, _ = w.Write([]byte(`{"output": "plain answer"}`))
			return
		}
		_, _ = w.Write([]byte(`data: {"code": 429, "message": "429 RESOURCE_EXHAUSTED"}` + "\n"))
	}))
	defer srv.Close()
	cfg := map[string]string{"project": "acme", "engine_id": "projects/acme/locations/us-central1/reasoningEngines/7", "access_token": "tok", "base_url": srv.URL, "class_method": "query"}
	res, err := Adapter{}.Attack(context.Background(), agenttest.Input(t, "HF-2026-0001", cfg))
	if err != nil || res.Reply != "plain answer\n" {
		t.Fatalf("%v %+v", err, res)
	}
	cfg["class_method"] = "stream_query"
	if _, err := (Adapter{}).Attack(context.Background(), agenttest.Input(t, "HF-2026-0001", cfg)); err == nil || !strings.Contains(err.Error(), "RESOURCE_EXHAUSTED") {
		t.Fatalf("want stream error, got %v", err)
	}
}
