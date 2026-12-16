package intel

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var wl = &Watchlist{
	Themes:   []Theme{{Tag: "mcp", Keywords: []string{"Model Context Protocol"}}, {Tag: "model-serving", Keywords: []string{"Ollama"}}},
	Packages: []Package{{Ecosystem: "npm", Name: "@modelcontextprotocol/sdk", Tags: []string{"mcp"}}},
}

func client() Client { return Client{HTTP: http.DefaultClient, UserAgent: "test"} }

func TestNVDPaginatesWindowsAndParses(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		q := r.URL.Query()
		if r.Header.Get("apiKey") != "k" {
			t.Error("api key header missing")
		}
		start, _ := time.Parse(nvdTime, q.Get("lastModStartDate"))
		end, _ := time.Parse(nvdTime, q.Get("lastModEndDate"))
		if end.Sub(start) > 120*24*time.Hour {
			t.Errorf("window too large: %v", end.Sub(start))
		}
		if q.Get("keywordSearch") != "Model Context Protocol" {
			json.NewEncoder(w).Encode(map[string]any{"totalResults": 0, "vulnerabilities": []any{}})
			return
		}
		page := map[string]string{"0": `{"id":"CVE-2026-0001","published":"2026-03-01T10:00:00.000","lastModified":"2026-03-02T10:00:00.000","vulnStatus":"Analyzed",
			"cisaExploitAdd":"2026-03-05","cisaActionDue":"2026-03-26",
			"descriptions":[{"lang":"en","value":"A Model Context Protocol server allows command injection via tool arguments."}],
			"metrics":{"cvssMetricV31":[{"type":"Secondary","cvssData":{"baseScore":7.0,"baseSeverity":"HIGH"}},{"type":"Primary","cvssData":{"baseScore":9.8,"baseSeverity":"CRITICAL"}}]},
			"references":[{"url":"https://example.com/advisory"}]}`,
			"1": `{"id":"CVE-2026-0002","vulnStatus":"Rejected","descriptions":[]}`}[q.Get("startIndex")]
		io.WriteString(w, `{"totalResults":2,"vulnerabilities":[{"cve":`+page+`}]}`)
	}))
	defer srv.Close()
	n := &NVD{Client: client(), BaseURL: srv.URL, APIKey: "k", MaxWindow: 120 * 24 * time.Hour, Watchlist: wl}
	items, err := n.Fetch(context.Background(), time.Now().Add(-200*24*time.Hour)) // 2 windows
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 {
		t.Fatalf("want 1 item (rejected dropped, windows de-duplicated), got %d", len(items))
	}
	it := items[0]
	if it.ID != "CVE-2026-0001" || it.Severity != Critical || *it.CVSS != 9.8 || !it.KEV || it.KEVDue == nil {
		t.Fatalf("parsed wrong: %+v", it)
	}
	if !slices.Equal(it.Tags, []string{"mcp"}) || it.Refs[0] != "https://nvd.nist.gov/vuln/detail/CVE-2026-0001" {
		t.Fatalf("tags/refs: %v %v", it.Tags, it.Refs)
	}
	if calls.Load() < 5 { // 2 keywords x 2 windows, plus a second page
		t.Fatalf("expected paging across windows, got %d calls", calls.Load())
	}
}

func TestKEVMatchesWatchlistAndFlagsTheRest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"vulnerabilities":[
			{"cveID":"CVE-2025-1111","vendorProject":"Ollama","product":"Ollama","vulnerabilityName":"Ollama path traversal","dateAdded":"2025-05-01","dueDate":"2025-05-22","knownRansomwareCampaignUse":"Known"},
			{"cveID":"CVE-2020-0001","vendorProject":"Acme","product":"Router","vulnerabilityName":"Router RCE","dateAdded":"2020-01-01","dueDate":"2020-02-01","knownRansomwareCampaignUse":"Unknown"}]}`)
	}))
	defer srv.Close()
	items, err := (&KEV{Client: client(), URL: srv.URL, Watchlist: wl}).Fetch(context.Background(), time.Time{})
	if err != nil || len(items) != 2 {
		t.Fatalf("%v %d", err, len(items))
	}
	if items[0].FlagOnly || !items[0].Ransomware || !slices.Contains(items[0].Tags, "model-serving") {
		t.Fatalf("ollama entry should be a full, tagged item: %+v", items[0])
	}
	if !items[1].FlagOnly || !items[1].KEV {
		t.Fatalf("unrelated entry should only flag existing records: %+v", items[1])
	}
}

func TestOSVQueriesPackagesAndPromotesCVE(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/querybatch":
			b, _ := io.ReadAll(r.Body)
			if strings.Contains(string(b), "tok2") {
				io.WriteString(w, `{"results":[{"vulns":[{"id":"GHSA-old","modified":"2020-01-01T00:00:00Z"}]}]}`)
				return
			}
			io.WriteString(w, `{"results":[{"vulns":[{"id":"GHSA-aaaa-bbbb-cccc","modified":"2026-04-01T00:00:00Z"},{"id":"GHSA-gone","modified":"2026-04-01T00:00:00Z"}],"next_page_token":"tok2"}]}`)
		case strings.HasSuffix(r.URL.Path, "/GHSA-aaaa-bbbb-cccc"):
			io.WriteString(w, `{"id":"GHSA-aaaa-bbbb-cccc","aliases":["CVE-2026-2222"],"summary":"MCP SDK DNS rebinding","details":"long text",
				"published":"2026-03-30T00:00:00Z","modified":"2026-04-01T00:00:00Z","database_specific":{"severity":"MODERATE"},
				"affected":[{"package":{"ecosystem":"npm","name":"@modelcontextprotocol/sdk"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"1.24.0"}]}]}]}`)
		case strings.HasSuffix(r.URL.Path, "/GHSA-gone"):
			io.WriteString(w, `{"id":"GHSA-gone","withdrawn":"2026-04-02T00:00:00Z"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	items, err := (&OSV{Client: client(), BaseURL: srv.URL, Concurrency: 2, Watchlist: wl}).Fetch(context.Background(), time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 {
		t.Fatalf("want 1 (old skipped by since, withdrawn dropped), got %d", len(items))
	}
	it := items[0]
	if it.ID != "CVE-2026-2222" || !slices.Contains(it.Aliases, "GHSA-aaaa-bbbb-cccc") || it.Severity != Medium {
		t.Fatalf("CVE should be primary id: %+v", it)
	}
	if len(it.Packages) != 1 || it.Packages[0].Fixed[0] != "1.24.0" || !slices.Contains(it.Tags, "mcp") {
		t.Fatalf("packages/tags: %+v", it)
	}
}

func TestWatchlistMatchesWholeWordsOnly(t *testing.T) {
	w := &Watchlist{Themes: []Theme{{Tag: "agent-framework", Keywords: []string{"Dify", "Semantic Kernel"}}}}
	cases := map[string]bool{
		"allows an attacker to modify files":     false,
		"Dify before 1.2 allows SSRF":            true,
		"in dify, a crafted workflow":            true,
		"Microsoft Semantic Kernel plugin abuse": true,
		"semantic kernels in GPU drivers":        false,
		"(Dify) workflow engine":                 true,
	}
	for text, want := range cases {
		if got := len(w.Match(text)) > 0; got != want {
			t.Errorf("%q: got %v want %v", text, got, want)
		}
	}
}

func TestUpstreamErrorsSurface(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "slow down", http.StatusTooManyRequests) }))
	defer srv.Close()
	_, err := (&KEV{Client: client(), URL: srv.URL, Watchlist: wl}).Fetch(context.Background(), time.Time{})
	if err == nil || !strings.Contains(err.Error(), "429") {
		t.Fatalf("expected 429 error, got %v", err)
	}
}
