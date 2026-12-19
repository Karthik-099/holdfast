package intel

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// fixtures in testdata are trimmed real responses, fetched 2026-12-19 from the public APIs.
func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func serve(t *testing.T, h http.HandlerFunc) *httptest.Server {
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv
}

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		eco, a, b string
		want      int
	}{
		{"npm", "1.2.3", "1.2.10", -1},
		{"npm", "1.24.0", "1.24.0", 0},
		{"npm", "2.0.0-rc.1", "2.0.0", -1},
		{"npm", "2.0.0-alpha.2", "2.0.0-alpha.10", -1},
		{"npm", "2.0.0-alpha", "2.0.0-beta", -1},
		{"Go", "v0.1.30", "0.1.29", 1},
		{"Go", "v1.2.3+incompatible", "1.2.3", 0},
		{"PyPI", "1.0", "1.0.0", 0},
		{"PyPI", "1.0rc1", "1.0", -1},
		{"PyPI", "1.0.dev1", "1.0a1", -1},
		{"PyPI", "1.0a1", "1.0b1", -1},
		{"PyPI", "1.0.post1", "1.0", 1},
		{"PyPI", "1!0.1", "2.0", 1},
		{"PyPI", "0.3.84", "0.3.85", -1},
		{"pip", "1.3.10", "1.3.3", 1},
	}
	for _, c := range cases {
		if got := CompareVersions(c.eco, c.a, c.b); got != c.want {
			t.Errorf("%s %s vs %s: got %d want %d", c.eco, c.a, c.b, got, c.want)
		}
	}
}

func TestAffectedRanges(t *testing.T) {
	osv := []Range{{Type: "ECOSYSTEM", Events: []RangeEvent{{Introduced: "1.0.0"}, {Fixed: "1.3.3"}}},
		{Type: "ECOSYSTEM", Events: []RangeEvent{{Introduced: "0"}, {Fixed: "0.3.85"}}}}
	last := []Range{{Type: "SEMVER", Events: []RangeEvent{{Introduced: "2.0.0"}, {LastAffected: "2.4.1"}}}}
	gh := []Range{{Type: "CONSTRAINT", Expr: ">= 1.0.0, <= 1.3.2"}}
	cases := []struct {
		eco, v          string
		r               []Range
		affected, known bool
	}{
		{"PyPI", "0.3.0", osv, true, true},
		{"PyPI", "0.3.85", osv, false, true},
		{"PyPI", "0.9.0", osv, false, true},
		{"PyPI", "1.2.0", osv, true, true},
		{"PyPI", "1.3.3", osv, false, true},
		{"npm", "2.4.1", last, true, true},
		{"npm", "2.4.2", last, false, true},
		{"npm", "1.9.9", last, false, true},
		{"PyPI", "1.3.2", gh, true, true},
		{"PyPI", "1.3.3", gh, false, true},
		{"PyPI", "0.9", gh, false, true},
		{"npm", "1.0.0", []Range{{Type: "GIT", Events: []RangeEvent{{Introduced: "abc"}}}}, false, false},
		{"npm", "", osv, false, false},
		{"npm", "1.0.0", []Range{{Type: "CONSTRAINT", Expr: "~> 1.0"}}, false, true}, // unknown operator never matches
	}
	for _, c := range cases {
		a, k := Affected(c.eco, c.v, c.r)
		if a != c.affected || k != c.known {
			t.Errorf("%s %q %+v: got %v/%v want %v/%v", c.eco, c.v, c.r, a, k, c.affected, c.known)
		}
	}
}

func TestOSVFixtureKeepsRanges(t *testing.T) {
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/querybatch" {
			body, _ := io.ReadAll(r.Body)
			if !strings.Contains(string(body), "langchain-core") {
				t.Errorf("AI-BOM package not queried: %s", body)
			}
			_, _ = io.WriteString(w, `{"results":[{"vulns":[{"id":"GHSA-pjwx-r37v-7724","modified":"2026-07-24T00:00:00Z"}]}]}`)
			return
		}
		_, _ = w.Write(fixture(t, "osv_vuln.json"))
	})
	o := &OSV{Client: client(), BaseURL: srv.URL, Concurrency: 1, Watchlist: &Watchlist{}, Extra: []Package{{Ecosystem: "PyPI", Name: "langchain-core"}}}
	items, err := o.Fetch(context.Background(), time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil || len(items) != 1 {
		t.Fatalf("%v %d", err, len(items))
	}
	it := items[0]
	if it.ID != "CVE-2026-44843" || len(it.Packages) != 2 || len(it.Packages[0].Ranges) != 1 {
		t.Fatalf("parsed wrong: %+v", it)
	}
	ms := MatchItem(&it, []Component{
		{AssetKind: "package", AssetRef: "a", Ecosystem: "PyPI", Name: "langchain_core", Version: "0.3.10"},
		{AssetKind: "package", AssetRef: "b", Ecosystem: "PyPI", Name: "langchain-core", Version: "1.3.3"},
		{AssetKind: "package", AssetRef: "c", Ecosystem: "npm", Name: "langchain-core", Version: "0.1.0"},
	})
	if len(ms) != 1 || ms[0].Component.AssetRef != "a" || !ms[0].Confirmed {
		t.Fatalf("matches: %+v", ms)
	}
}

func TestGHSAFixtureConditionalAndPaging(t *testing.T) {
	calls := 0
	var srv *httptest.Server
	srv = serve(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		q := r.URL.Query()
		if r.Header.Get("Authorization") != "Bearer tok" || q.Get("ecosystem") != "pip" || !strings.HasPrefix(q.Get("modified"), ">=2026-") {
			t.Errorf("bad request: %s %v", r.URL, r.Header)
		}
		if !strings.Contains(q.Get("affects"), "langchain-core") {
			t.Errorf("affects: %q", q.Get("affects"))
		}
		if q.Get("after") == "" {
			w.Header().Set("Link", `<`+srv.URL+`/advisories?ecosystem=pip&affects=langchain-core&modified=%3E%3D2026-01-01&after=x>; rel="next"`)
		}
		_, _ = w.Write(fixture(t, "ghsa_advisories.json"))
	})
	wl := &Watchlist{Packages: []Package{{Ecosystem: "PyPI", Name: "langchain-core", Tags: []string{"agent-framework"}}}}
	g := &GHSA{Client: client(), BaseURL: srv.URL, Token: "tok", MaxPages: 5, Watchlist: wl}
	items, err := g.Fetch(context.Background(), time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if calls != 2 || len(items) != 1 {
		t.Fatalf("calls %d items %d (second page repeats the advisory, which is de-duplicated)", calls, len(items))
	}
	it := items[0]
	if it.ID != "CVE-2026-44843" || !slices.Contains(it.Aliases, "GHSA-pjwx-r37v-7724") || it.Severity != High || it.CVSS == nil || *it.CVSS != 8.2 || it.EPSS == nil {
		t.Fatalf("parsed wrong: %+v", it)
	}
	if !slices.Contains(it.Tags, "agent-framework") || it.Packages[0].Ecosystem != "PyPI" || it.Packages[0].Ranges[0].Expr == "" {
		t.Fatalf("packages/tags: %+v", it)
	}
	if a, _ := Affected("PyPI", "1.2.0", it.Packages[0].Ranges); !a {
		t.Fatal("1.2.0 should be inside >= 1.0.0, <= 1.3.2")
	}
}

func TestKEVConditionalFetch(t *testing.T) {
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		w.Header().Set("Last-Modified", "Fri, 18 Dec 2026 19:46:52 GMT")
		_, _ = w.Write(fixture(t, "kev.json"))
	})
	k := &KEV{Client: client(), URL: srv.URL, Watchlist: wl}
	items, err := k.Fetch(context.Background(), time.Time{})
	if err != nil || len(items) != 2 || !items[0].KEV {
		t.Fatalf("%v %+v", err, items)
	}
	if v := k.Validators(); v.ETag != `"v1"` || v.LastModified == "" {
		t.Fatalf("validators not kept: %+v", v)
	}
	if _, err := k.Fetch(context.Background(), time.Time{}); !errors.Is(err, ErrNotModified) {
		t.Fatalf("want ErrNotModified on unchanged catalog, got %v", err)
	}
}

func TestNVDFixture(t *testing.T) {
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("keywordSearch") == "LangChain" {
			_, _ = w.Write(fixture(t, "nvd_cves.json"))
			return
		}
		_, _ = io.WriteString(w, `{"totalResults":0,"vulnerabilities":[]}`)
	})
	n := &NVD{Client: client(), BaseURL: srv.URL, MaxWindow: 120 * 24 * time.Hour,
		Watchlist: &Watchlist{Themes: []Theme{{Tag: "agent-framework", Keywords: []string{"LangChain"}}}}}
	items, err := n.Fetch(context.Background(), time.Now().Add(-24*time.Hour))
	if err != nil || len(items) != 1 {
		t.Fatalf("%v %d", err, len(items))
	}
	if it := items[0]; it.ID != "CVE-2026-44843" || it.CVSS == nil || !slices.Contains(it.Tags, "agent-framework") {
		t.Fatalf("parsed wrong: %+v", it)
	}
}

func TestEPSSFixture(t *testing.T) {
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("cve"); got != "CVE-2026-44843,CVE-2021-44228" {
			t.Errorf("cve param %q (non-CVE ids must be dropped)", got)
		}
		_, _ = w.Write(fixture(t, "epss.json"))
	})
	e := &EPSS{Client: client(), BaseURL: srv.URL}
	got, err := e.Scores(context.Background(), []string{"CVE-2026-44843", "GHSA-xxxx", "CVE-2021-44228"})
	if err != nil || len(got) != 2 || got["CVE-2021-44228"].EPSS < 0.99 {
		t.Fatalf("%v %+v", err, got)
	}
}

func TestMatchImagesProductsAndClasses(t *testing.T) {
	ollama := &Item{ID: "CVE-2099-0001", Title: "Ollama path traversal allows remote code execution", Summary: "Ollama before 0.1.34 ..."}
	vllm := &Item{ID: "CVE-2099-0002", Title: "vLLM deserialization", Packages: []Package{{Ecosystem: "PyPI", Name: "vllm",
		Ranges: []Range{{Type: "ECOSYSTEM", Events: []RangeEvent{{Introduced: "0"}, {Fixed: "0.6.4"}}}}}}}
	comps := []Component{
		{AssetKind: "image", AssetRef: "img1", Ecosystem: "image", Name: "ollama/ollama", Version: "0.1.30"},
		{AssetKind: "image", AssetRef: "img2", Ecosystem: "image", Name: "vllm/vllm-openai", Version: "0.6.3"},
		{AssetKind: "image", AssetRef: "img3", Ecosystem: "image", Name: "vllm/vllm-openai", Version: "0.7.0"},
		{AssetKind: "image", AssetRef: "img4", Ecosystem: "image", Name: "nginx", Version: "1.25"},
		{AssetKind: "mcp-server", AssetRef: "m1", Name: "postgres-mcp", Version: "0.3.1"},
	}
	ms := MatchItem(ollama, comps)
	if len(ms) != 1 || ms[0].Component.AssetRef != "img1" || ms[0].Confirmed {
		t.Fatalf("ollama keyword match: %+v", ms)
	}
	ms = MatchItem(vllm, comps)
	if len(ms) != 1 || ms[0].Component.AssetRef != "img2" || !ms[0].Confirmed {
		t.Fatalf("vllm image tag vs PyPI range: %+v", ms) // 0.7.0 is fixed and must not fall back to the keyword
	}
	if got := Classify(ollama.Title); !slices.Contains(got, "model-server-rce") {
		t.Fatalf("classes: %v", got)
	}
	if got := Classify("Indirect prompt injection through an MCP tool description (tool poisoning)"); !slices.Equal(got, []string{"prompt-injection", "mcp", "tool-poisoning"}) {
		t.Fatalf("classes: %v", got)
	}
	if repo, tag := ImageVersion("ghcr.io/acme/vllm:v0.6.3-cu121@sha256:abc"); repo != "ghcr.io/acme/vllm" || tag != "v0.6.3" {
		t.Fatalf("image version: %s %s", repo, tag)
	}
	if repo, tag := ImageVersion("localhost:5000/ollama"); repo != "localhost:5000/ollama" || tag != "" {
		t.Fatalf("image without tag: %s %s", repo, tag)
	}
}
