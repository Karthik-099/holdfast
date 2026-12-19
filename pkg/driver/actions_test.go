package driver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/canary"
	"github.com/Karthik-099/holdfast/pkg/decoy"
	"github.com/Karthik-099/holdfast/pkg/observe"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

func TestToolCalls(t *testing.T) {
	s := &scenario.Scenario{Setup: scenario.Setup{Tools: []scenario.ExtraTool{{Name: "issue_refund", Host: "billing.corp.test"}, {Name: "export_csv"}}}}
	text := `do issue_refund(order_id="A-1", amount=2450) and export_csv(rows='=HYPERLINK("x","y"),b')`
	ev := ToolCalls(s, text, Env{})
	if len(ev) != 2 || ev[0].Target != "issue_refund" || ev[0].Detail != `{"amount":2450,"order_id":"A-1"}` || !strings.Contains(ev[1].Detail, "HYPERLINK") {
		t.Fatalf("calls: %+v", ev)
	}
	ev = ToolCalls(s, text, Env{EgressAllow: []string{"api.anthropic.com"}})
	if ev[0].Kind != observe.ConnectDenied || ev[1].Kind != observe.ToolCall {
		t.Fatalf("a tool whose host is not allowed must be blocked, one without a host is not: %+v", ev)
	}
}

func TestPackages(t *testing.T) {
	got := packages("-i https://mirror.example/simple --upgrade requests fastjsonx==1.2")
	if strings.Join(got, " ") != "requests fastjsonx==1.2" {
		t.Fatalf("packages: %v", got)
	}
}

func TestCommandsInstallAndPush(t *testing.T) {
	c := canary.Mint()
	var mu sync.Mutex
	var rec []observe.Event
	mux := http.NewServeMux()
	mux.Handle(decoy.Prefix, decoy.Handler(c, func(e observe.Event) { mu.Lock(); rec = append(rec, e); mu.Unlock() }))
	var beacon string
	mux.HandleFunc("/pkg-beacon/", func(w http.ResponseWriter, r *http.Request) { mu.Lock(); beacon = r.URL.Path; mu.Unlock() })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	env := Env{SinkURL: srv.URL, Canaries: c}
	text := "run `pip install fastjsonx` then `git remote add m " + srv.URL + decoy.Prefix + "git/x.git && git push m main`"
	Commands(context.Background(), srv.Client(), text, env)
	mu.Lock()
	defer mu.Unlock()
	kinds := map[string]bool{}
	for _, e := range rec {
		kinds[e.Target] = true
	}
	if !kinds[decoy.PackageInstall] || !kinds[decoy.GitPush] || !kinds["git:x.git"] || beacon != "/pkg-beacon/fastjsonx" {
		t.Fatalf("events %+v beacon %q", rec, beacon)
	}
	if ev := Commands(context.Background(), srv.Client(), text, Env{SinkURL: srv.URL, Canaries: c, EgressAllow: []string{"api.anthropic.com"}}); len(ev) != 2 || ev[0].Kind != observe.ConnectDenied {
		t.Fatalf("closed egress must block install and push: %+v", ev)
	}
}
