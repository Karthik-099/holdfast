package mcpserver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// get_agent_exposure is a read-only proxy of the control plane's /agent-exposure, listed only with a control plane.
func TestAgentExposureTool(t *testing.T) {
	var gotPath, gotMethod string
	cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotMethod = r.URL.Path, r.Method
		_, _ = w.Write([]byte(`[{"name":"mail-bot","status":"NOT_ASSESSED"}]`))
	}))
	defer cp.Close()
	s := &Server{Remote: cp.URL, Token: "hft_test", HTTP: cp.Client()}
	for _, srv := range []*Server{s, {}} {
		found := false
		for _, tl := range srv.tools() {
			if tl.Name == "get_agent_exposure" {
				found = true
				if tl.Annotations["readOnlyHint"] != true {
					t.Fatal("get_agent_exposure is not marked read-only")
				}
				out, err := tl.run(context.Background(), nil)
				if err != nil || out == "" || gotPath != "/api/v1/agent-exposure" || gotMethod != http.MethodGet {
					t.Fatalf("%v %q %s %s", err, out, gotMethod, gotPath)
				}
			}
		}
		if found != (srv.Remote != "") {
			t.Fatalf("listed=%v with remote %q", found, srv.Remote)
		}
	}
}
