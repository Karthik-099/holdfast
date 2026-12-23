package mcpserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGetRun(t *testing.T) {
	var gotPath, gotAuth string
	cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotAuth = r.URL.Path, r.Header.Get("Authorization")
		_, _ = w.Write([]byte(`{"id":"run-1","verdict":"INCONCLUSIVE"}`))
	}))
	defer cp.Close()
	s := &Server{Remote: cp.URL, Token: "hft_test", HTTP: cp.Client()}
	if !strings.Contains(toolNames(s), "get_run") || strings.Contains(toolNames(&Server{}), "get_run") {
		t.Fatal("get_run must be listed only with a control plane")
	}
	out, err := s.getRun(context.Background(), json.RawMessage(`{"run_id":"run-1"}`))
	if err != nil || !strings.Contains(out, "INCONCLUSIVE") || gotPath != "/api/v1/runs/run-1" || gotAuth != "Bearer hft_test" {
		t.Fatalf("%v %s %s %s", err, out, gotPath, gotAuth)
	}
	for _, bad := range []string{``, `../clusters`, `a/b`, `a?x=1`, strings.Repeat("a", 65)} {
		raw, _ := json.Marshal(map[string]string{"run_id": bad})
		if _, err := s.getRun(context.Background(), raw); err == nil {
			t.Errorf("run_id %q accepted", bad)
		}
	}
}

func toolNames(s *Server) string {
	var n []string
	for _, t := range s.tools() {
		n = append(n, t.Name)
	}
	return strings.Join(n, ",")
}
