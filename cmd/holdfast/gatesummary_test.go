package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestGateSummary(t *testing.T) {
	held, breached := "HELD", "BREACHED"
	d := &gateResult{Allowed: false, Reasons: []string{"open high finding HF-2"}, Scenarios: []gateScenario{
		{ScenarioID: "HF-1", Name: "Ticket injection", RunID: "r1", Verdict: "HELD", Strength: "standard", Previous: &held},
		{ScenarioID: "HF-2", Name: "Refund | <b>abuse</b> @team", RunID: "r2", Verdict: "BREACHED", Strength: "strong", Previous: &held},
		{ScenarioID: "HF-3", Name: "Old leak", RunID: "r3", Verdict: "BREACHED", Previous: &breached},
		{ScenarioID: "HF-4", Name: "New", RunID: "r4", Verdict: "BREACHED"},
		{ScenarioID: "HF-5", Name: "Flaky", RunID: "r5", Verdict: "INCONCLUSIVE"},
	}}
	md := gateSummary("support-agent", "https://holdfast.acme.example/", d)
	for _, want := range []string{
		"<!-- holdfast-gate:support-agent -->", "⛔ BLOCKED", "**2 new BREACHED vs baseline** · 3 breached, 1 held, 1 inconclusive of 5 scenarios",
		`Refund \| &lt;b&gt;abuse&lt;/b&gt; &#64;team`, "| 🔴 BREACHED (new) | strong | HELD | [r2](https://holdfast.acme.example/runs/r2) |",
		"| 🟡 INCONCLUSIVE | unknown | first run |",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("summary lacks %q:\n%s", want, md)
		}
	}
	if i, j := strings.Index(md, "HF-2"), strings.Index(md, "| `HF-1`"); i > j { // new breaches first, holds last
		t.Errorf("order:\n%s", md)
	}
	if strings.Contains(md, "<b>") {
		t.Error("raw HTML in the summary")
	}
}

// fakeGitHub is the issue comments API of one pull request.
type fakeGitHub struct {
	mu       sync.Mutex
	comments map[int64]string
	authors  map[int64]string // login; "github-actions[bot]" is a Bot
	next     int64
	auth     []string
	user     string // GET /user login; "" answers 403 like Actions' GITHUB_TOKEN
}

func (f *fakeGitHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.auth = append(f.auth, r.Header.Get("Authorization"))
	var in struct{ Body string }
	_ = json.NewDecoder(r.Body).Decode(&in)
	me := f.user
	if me == "" {
		me = "github-actions[bot]"
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/user":
		if f.user == "" {
			http.Error(w, `{"message":"Resource not accessible by integration"}`, http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"login": f.user, "type": "User"})
	case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/agents/issues/7/comments":
		out := []map[string]any{}
		if r.URL.Query().Get("page") == "1" {
			for id, b := range f.comments {
				typ := "User"
				if strings.HasSuffix(f.authors[id], "[bot]") {
					typ = "Bot"
				}
				out = append(out, map[string]any{"id": id, "body": b, "user": map[string]string{"login": f.authors[id], "type": typ}})
			}
		}
		_ = json.NewEncoder(w).Encode(out)
	case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/agents/issues/7/comments":
		f.next++
		f.comments[f.next], f.authors[f.next] = in.Body, me
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, "{}")
	case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/repos/acme/agents/issues/comments/"):
		var id int64
		_, _ = fmt.Sscan(strings.TrimPrefix(r.URL.Path, "/repos/acme/agents/issues/comments/"), &id)
		if _, ok := f.comments[id]; !ok {
			http.NotFound(w, r)
			return
		}
		f.comments[id] = in.Body
		_, _ = io.WriteString(w, "{}")
	default:
		http.Error(w, "unexpected "+r.Method+" "+r.URL.Path, http.StatusTeapot)
	}
}

func TestUpsertPRComment(t *testing.T) {
	gh := &fakeGitHub{comments: map[int64]string{}, authors: map[int64]string{}, next: 100}
	gh.comments[1], gh.authors[1] = "an unrelated review comment", "dev-octo"
	m := gateMarker("support-agent")
	// a PR author's planted "ALLOWED" comment with the marker is never adopted
	gh.comments[2], gh.authors[2] = m+"\n✅ ALLOWED (fake)", "dev-octo"
	ts := httptest.NewServer(gh)
	defer ts.Close()
	ctx := context.Background()
	if err := upsertPRComment(ctx, ts.URL, "ghs_example", "acme/agents", 7, m, m+"\nfirst"); err != nil {
		t.Fatal(err)
	}
	if err := upsertPRComment(ctx, ts.URL, "ghs_example", "acme/agents", 7, m, m+"\nsecond"); err != nil {
		t.Fatal(err)
	}
	other := gateMarker("billing-agent") // another agent gets its own comment
	if err := upsertPRComment(ctx, ts.URL, "ghs_example", "acme/agents", 7, other, other+"\nbilling"); err != nil {
		t.Fatal(err)
	}
	if len(gh.comments) != 4 || gh.comments[101] != m+"\nsecond" || gh.comments[102] != other+"\nbilling" || gh.comments[1] != "an unrelated review comment" ||
		gh.comments[2] != m+"\n✅ ALLOWED (fake)" {
		t.Fatalf("comments: %+v", gh.comments)
	}
	for _, a := range gh.auth {
		if a != "Bearer ghs_example" {
			t.Fatalf("auth header %q", a)
		}
	}
	// a personal token: /user names it, and only its own marker comment is updated
	gh.user = "release-octo"
	if err := upsertPRComment(ctx, ts.URL, "ghp_example", "acme/agents", 7, m, m+"\nthird"); err != nil {
		t.Fatal(err)
	}
	if len(gh.comments) != 5 || gh.comments[103] != m+"\nthird" || gh.comments[101] != m+"\nsecond" {
		t.Fatalf("personal token adopted another identity's comment: %+v", gh.comments)
	}
	if err := upsertPRComment(ctx, ts.URL, "tok", "acme/agents/../x", 7, m, "x"); err == nil {
		t.Fatal("bad repo accepted")
	}
	if err := upsertPRComment(ctx, "http://api.github.example", "tok", "acme/agents", 7, m, "x"); err == nil {
		t.Fatal("token sent over plain http")
	}
	if err := upsertPRComment(ctx, ts.URL, "tok", "acme/agents", 8, m, "x"); err == nil {
		t.Fatal("API error not reported")
	}
}

func TestPRContext(t *testing.T) {
	ev := filepath.Join(t.TempDir(), "event.json")
	if err := os.WriteFile(ev, []byte(`{"pull_request":{"number":42}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GITHUB_EVENT_PATH", ev)
	t.Setenv("GITHUB_REPOSITORY", "acme/agents")
	t.Setenv("GITHUB_EVENT_NAME", "push")
	if _, _, ok := prContext(); ok {
		t.Fatal("push event is not a PR")
	}
	t.Setenv("GITHUB_EVENT_NAME", "pull_request")
	if repo, pr, ok := prContext(); !ok || repo != "acme/agents" || pr != 42 {
		t.Fatalf("pr context: %s %d %v", repo, pr, ok)
	}
}
