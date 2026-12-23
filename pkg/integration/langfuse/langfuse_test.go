package langfuse

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/integration"
)

func TestDiscover(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != "pk-lf-test" || p != "sk-lf-test" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		file := map[string]string{"/api/public/traces": "traces.json", "/api/public/observations": "observations.json"}[r.URL.Path]
		b, err := os.ReadFile("testdata/" + file)
		if err != nil || r.URL.Query().Get("page") != "1" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write(b)
	}))
	defer srv.Close()
	p := Provider{HTTP: srv.Client()}
	env := integration.Env{Config: map[string]string{"host": srv.URL, "public_key": "pk-lf-test", "secret_key": "sk-lf-test"}}
	if res, _ := p.Test(context.Background(), env); !res.OK {
		t.Fatalf("test: %+v", res)
	}
	ts, err := p.Discover(context.Background(), env)
	if err != nil || len(ts) != 2 {
		t.Fatalf("%v %+v", err, ts)
	}
	inv, sup := ts[0], ts[1]
	tools := sup.Attributes["tools"].([]map[string]string)
	if sup.Name != "support-bot" || sup.Attributes["traces"] != 2 || len(tools) != 2 || tools[0]["name"] != "fetch_url" || tools[1]["name"] != "send_email" ||
		!slices.Equal(sup.Attributes["models"].([]string), []string{"gpt-4o-mini"}) {
		t.Fatalf("support-bot: %+v", sup)
	}
	if inv.Name != "invoice-agent" || inv.Attributes["tools"].([]map[string]string)[0]["name"] != "query_invoices" || inv.Kind != "langfuse-agent" {
		t.Fatalf("invoice-agent: %+v", inv)
	}
	env.Config["secret_key"] = "wrong"
	if res, _ := p.Test(context.Background(), env); res.OK {
		t.Fatal("bad key accepted")
	}
	env.Config["host"] = "http://cloud.langfuse.com"
	if _, err := p.Discover(context.Background(), env); err == nil {
		t.Fatal("plain http host must be refused")
	}
}
