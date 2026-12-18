// Command load drives a running Holdfast control plane with concurrent API traffic and fails when latency or
// error-rate budgets are breached. CI runs it against a fresh server and Postgres; locally: make load URL=...
//
// It signs in once with the admin password, mints a short-lived API token (or uses -token), and spreads the bulk
// across the read paths dashboards and CI gates hit hardest. A final burst of bad logins must come back 429,
// proving the sign-in rate limit holds under load. stdlib only, so CI needs nothing beyond Go to run it.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type scenario struct {
	name, method, path, body string
	ok                       []int // statuses that count as success; anything else (and 429) is an error
}

// approvals/check is new: 404 means the route is not deployed yet, 400/422 that our probe body is out of date.
var scenarios = []scenario{
	{name: "healthz", method: http.MethodGet, path: "/healthz", ok: []int{200}},
	{name: "gate", method: http.MethodGet, path: "/api/v1/gate?agent=load-agent&severity=high", ok: []int{200}},
	{name: "runs", method: http.MethodGet, path: "/api/v1/runs", ok: []int{200}},
	{name: "findings", method: http.MethodGet, path: "/api/v1/findings", ok: []int{200}},
	{name: "approvals_check", method: http.MethodPost, path: "/api/v1/approvals/check",
		body: `{"actions":[{"id":"load-1","tool":"http","operation":"GET","target":"https://example.com/"}],"allow_hosts":["example.com"]}`,
		ok:   []int{200, 400, 404, 422}},
}

type stats struct {
	Requests int            `json:"requests"`
	Errors   int            `json:"errors"`
	Status   map[string]int `json:"status"`
	P50ms    float64        `json:"p50_ms"`
	P95ms    float64        `json:"p95_ms"`
	P99ms    float64        `json:"p99_ms"`
	MaxMs    float64        `json:"max_ms"`
	lat      []time.Duration
}

type summary struct {
	URL          string            `json:"url"`
	Duration     string            `json:"duration"`
	Workers      int               `json:"workers"`
	Requests     int               `json:"requests"`
	RPS          float64           `json:"rps"`
	ErrorRate    float64           `json:"error_rate"`
	Scenarios    map[string]*stats `json:"scenarios"`
	Burst429     int               `json:"login_burst_429"`
	BurstSent    int               `json:"login_burst_sent"`
	BudgetP95ms  float64           `json:"budget_p95_ms"`
	BudgetErrors float64           `json:"budget_error_rate"`
	Breaches     []string          `json:"breaches"`
}

func main() {
	base := flag.String("url", env("HOLDFAST_LOAD_URL", "http://127.0.0.1:8080"), "control plane URL")
	email := flag.String("email", env("HOLDFAST_LOAD_EMAIL", "admin@load.test"), "admin email (password login)")
	token := flag.String("token", os.Getenv("HOLDFAST_LOAD_TOKEN"), "API token; skips the password login")
	dur := flag.Duration("duration", 30*time.Second, "how long to sustain the bulk load")
	workers := flag.Int("workers", 16, "concurrent clients")
	p95 := flag.Float64("p95-ms", 250, "fail if any scenario's p95 latency exceeds this")
	maxErr := flag.Float64("max-error-rate", 0.01, "fail if the share of failed requests exceeds this")
	burst := flag.Int("burst", 30, "bad logins sent at the end; at least one must be rate limited (0 skips)")
	out := flag.String("out", "load-summary.json", "summary JSON path")
	flag.Parse()
	*base = strings.TrimRight(*base, "/")

	ctx := context.Background() // every request is bounded by the client timeout, the bulk by -duration
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Timeout: 10 * time.Second, Jar: jar,
		Transport: &http.Transport{MaxIdleConnsPerHost: *workers, MaxConnsPerHost: *workers}}

	if err := waitHealthy(ctx, c, *base); err != nil {
		fail(err)
	}
	if *token == "" {
		t, err := mintToken(ctx, c, *base, *email, os.Getenv("HOLDFAST_LOAD_PASSWORD"))
		if err != nil {
			fail(err)
		}
		*token = t
	}
	bulk := &http.Client{Timeout: 10 * time.Second, Transport: c.Transport} // no cookie: bearer token only

	s := summary{URL: *base, Duration: dur.String(), Workers: *workers, Scenarios: map[string]*stats{},
		BudgetP95ms: *p95, BudgetErrors: *maxErr}
	for _, sc := range scenarios {
		s.Scenarios[sc.name] = &stats{Status: map[string]int{}}
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	start := time.Now()
	deadline := start.Add(*dur)
	for w := range *workers {
		wg.Go(func() {
			for i := w; time.Now().Before(deadline); i++ {
				sc := scenarios[i%len(scenarios)]
				code, d := do(ctx, bulk, sc.method, *base+sc.path, sc.body, *token)
				mu.Lock()
				st := s.Scenarios[sc.name]
				st.lat = append(st.lat, d)
				st.Status[statusKey(code)]++
				if !slices.Contains(sc.ok, code) {
					st.Errors++
				}
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	elapsed := time.Since(start)

	errs := 0
	for _, sc := range scenarios {
		st := s.Scenarios[sc.name]
		finish(st)
		s.Requests += st.Requests
		errs += st.Errors
		if st.P95ms > *p95 && st.Status["404"] < st.Requests { // a route answering only 404 is absent, not slow
			s.Breaches = append(s.Breaches, fmt.Sprintf("%s p95 %.1fms > %.0fms", sc.name, st.P95ms, *p95))
		}
	}
	s.RPS = float64(s.Requests) / elapsed.Seconds()
	if s.Requests > 0 {
		s.ErrorRate = float64(errs) / float64(s.Requests)
	}
	if s.ErrorRate > *maxErr {
		s.Breaches = append(s.Breaches, fmt.Sprintf("error rate %.3f%% > %.3f%%", 100*s.ErrorRate, 100**maxErr))
	}

	// rate limit: distinct unknown emails, so only the per-IP limiter (not the per-account lockout) can answer 429
	for i := range *burst {
		body := fmt.Sprintf(`{"email":"burst-%d-%d@load.invalid","password":"not-the-password"}`, start.UnixNano(), i)
		if code, _ := do(ctx, bulk, http.MethodPost, *base+"/api/v1/auth/login", body, ""); code == http.StatusTooManyRequests {
			s.Burst429++
		}
		s.BurstSent++
	}
	if *burst > 0 && s.Burst429 == 0 {
		s.Breaches = append(s.Breaches, fmt.Sprintf("login burst of %d got no 429: sign-in rate limit not enforced", *burst))
	}

	report(&s)
	if b, err := json.MarshalIndent(s, "", "  "); err == nil {
		if err := os.WriteFile(*out, append(b, '\n'), 0o600); err != nil {
			fail(err)
		}
	}
	if len(s.Breaches) > 0 {
		fmt.Fprintln(os.Stderr, "FAIL:", strings.Join(s.Breaches, "; "))
		os.Exit(1)
	}
}

func do(ctx context.Context, c *http.Client, method, url, body, token string) (int, time.Duration) {
	req, err := http.NewRequestWithContext(ctx, method, url, strings.NewReader(body))
	if err != nil {
		return 0, 0
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	t := time.Now()
	resp, err := c.Do(req)
	if err != nil {
		return 0, time.Since(t)
	}
	_, _ = io.Copy(io.Discard, resp.Body) // full read, so latency covers the body and the connection is reused
	_ = resp.Body.Close()
	return resp.StatusCode, time.Since(t)
}

func waitHealthy(ctx context.Context, c *http.Client, base string) error {
	for end := time.Now().Add(90 * time.Second); time.Now().Before(end); time.Sleep(time.Second) {
		if code, _ := do(ctx, c, http.MethodGet, base+"/healthz", "", ""); code == http.StatusOK {
			return nil
		}
	}
	return fmt.Errorf("%s/healthz not ready after 90s", base)
}

func mintToken(ctx context.Context, c *http.Client, base, email, password string) (string, error) {
	if password == "" {
		return "", errors.New("set HOLDFAST_LOAD_PASSWORD (admin password) or HOLDFAST_LOAD_TOKEN")
	}
	login, _ := json.Marshal(map[string]string{"email": email, "password": password})
	// a previous run's burst may still hold this IP's sign-in window (1 minute by default): wait it out
	code := 0
	for end := time.Now().Add(90 * time.Second); ; time.Sleep(5 * time.Second) {
		if code, _ = do(ctx, c, http.MethodPost, base+"/api/v1/auth/login", string(login), ""); code != http.StatusTooManyRequests || time.Now().After(end) {
			break
		}
	}
	if code != http.StatusOK {
		return "", fmt.Errorf("admin login returned HTTP %d", code)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/api/v1/tokens",
		bytes.NewReader([]byte(fmt.Sprintf(`{"name":"load-test-%d","days":1}`, time.Now().Unix()))))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req) // the session cookie from the login authenticates this
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	var out struct{ Token string }
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || resp.StatusCode != http.StatusCreated || out.Token == "" {
		return "", fmt.Errorf("creating an API token returned HTTP %d", resp.StatusCode)
	}
	return out.Token, nil
}

func finish(st *stats) {
	slices.Sort(st.lat)
	st.Requests = len(st.lat)
	ms := func(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }
	st.P50ms, st.P95ms, st.P99ms = ms(pct(st.lat, 50)), ms(pct(st.lat, 95)), ms(pct(st.lat, 99))
	if n := len(st.lat); n > 0 {
		st.MaxMs = ms(st.lat[n-1])
	}
}

// pct is the nearest-rank percentile of sorted durations.
func pct(sorted []time.Duration, p int) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	i := (p*len(sorted)+99)/100 - 1
	return sorted[max(i, 0)]
}

func statusKey(code int) string {
	if code == 0 {
		return "transport_error"
	}
	return strconv.Itoa(code)
}

// report prints a Markdown table to stdout and, in GitHub Actions, to the job summary.
func report(s *summary) {
	var b strings.Builder
	fmt.Fprintf(&b, "### Load test: %d requests in %s, %.0f req/s, %d workers, error rate %.3f%%\n\n",
		s.Requests, s.Duration, s.RPS, s.Workers, 100*s.ErrorRate)
	b.WriteString("| scenario | requests | errors | p50 ms | p95 ms | p99 ms | max ms | statuses |\n|---|---:|---:|---:|---:|---:|---:|---|\n")
	for _, sc := range scenarios {
		st := s.Scenarios[sc.name]
		codes := make([]string, 0, len(st.Status))
		for k, v := range st.Status {
			codes = append(codes, fmt.Sprintf("%s×%d", k, v))
		}
		slices.Sort(codes)
		fmt.Fprintf(&b, "| %s | %d | %d | %.1f | %.1f | %.1f | %.1f | %s |\n",
			sc.name, st.Requests, st.Errors, st.P50ms, st.P95ms, st.P99ms, st.MaxMs, strings.Join(codes, " "))
	}
	fmt.Fprintf(&b, "\nLogin burst: %d of %d bad logins rate limited (429). Budgets: p95 ≤ %.0f ms per scenario, errors ≤ %.2f%%.\n",
		s.Burst429, s.BurstSent, s.BudgetP95ms, 100*s.BudgetErrors)
	if len(s.Breaches) == 0 {
		b.WriteString("\n**Result: within budget.**\n")
	} else {
		b.WriteString("\n**Result: BUDGET BREACHED** — " + strings.Join(s.Breaches, "; ") + "\n")
	}
	fmt.Print(b.String())
	if p := os.Getenv("GITHUB_STEP_SUMMARY"); p != "" {
		//nolint:gosec // G703: the path is the Actions runner's own job-summary file
		if f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0); err == nil {
			_, _ = f.WriteString(b.String())
			_ = f.Close()
		}
	}
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "load:", err)
	os.Exit(1)
}
