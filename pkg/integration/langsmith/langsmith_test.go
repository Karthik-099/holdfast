package langsmith

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/integration"
)

func TestDiscover(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "lsv2_test" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		file := ""
		switch r.URL.Path {
		case "/api/v1/sessions":
			file = "sessions.json"
		case "/api/v1/runs/query":
			var q struct {
				Session []string `json:"session"`
				Cursor  string   `json:"cursor"`
			}
			_ = json.NewDecoder(r.Body).Decode(&q)
			switch {
			case q.Session[0] != "11111111-1111-4111-8111-111111111111":
				_, _ = w.Write([]byte(`{"runs":[],"cursors":{}}`))
				return
			case q.Cursor == "cur-2":
				file = "runs_page2.json"
			default:
				file = "runs_page1.json"
			}
		}
		b, err := os.ReadFile("testdata/" + file)
		if err != nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write(b)
	}))
	defer srv.Close()
	p := Provider{HTTP: srv.Client()}
	env := integration.Env{Config: map[string]string{"api_url": srv.URL, "api_key": "lsv2_test"}}
	if res, _ := p.Test(context.Background(), env); !res.OK {
		t.Fatalf("test: %+v", res)
	}
	ts, err := p.Discover(context.Background(), env)
	if err != nil || len(ts) != 1 {
		t.Fatalf("want only the active project: %v %+v", err, ts)
	}
	a := ts[0]
	tools := a.Attributes["tools"].([]map[string]string)
	if a.Kind != "langsmith-agent" || a.Name != "support-bot" || a.Attributes["runs"] != 6 || len(tools) != 2 || tools[0]["name"] != "query_orders" ||
		!slices.Equal(a.Attributes["models"].([]string), []string{"claude-haiku-5-5", "gpt-4o"}) {
		t.Fatalf("agent: %+v", a)
	}
	env.Config["api_key"] = "nope"
	if res, _ := p.Test(context.Background(), env); res.OK {
		t.Fatal("bad key accepted")
	}
}
