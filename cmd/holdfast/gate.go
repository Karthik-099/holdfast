package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// cmdGate asks the control plane whether an agent may ship. For an Argo CD PreSync hook or a CI step:
// exit 0 allowed, 1 blocked, 2 error. Needs HOLDFAST_URL and an API token in HOLDFAST_TOKEN.
func cmdGate(ctx context.Context, args []string) (int, error) {
	fs := flag.NewFlagSet("gate", flag.ExitOnError)
	agent := fs.String("agent", "", "registered agent name (required)")
	sev := fs.String("severity", "", "block on open findings at or above this severity (default: the server's gate.block_severity)")
	server := fs.String("server", os.Getenv("HOLDFAST_URL"), "control plane URL (HOLDFAST_URL)")
	summary := fs.Bool("summary", false, "write a Markdown summary to $GITHUB_STEP_SUMMARY (stdout outside GitHub Actions)")
	prComment := fs.Bool("pr-comment", false, "with --summary: in a GitHub pull_request run, post or update one PR comment (GITHUB_TOKEN, pull-requests: write)")
	_ = fs.Parse(args) // ExitOnError: never returns an error
	tok := os.Getenv("HOLDFAST_TOKEN")
	if *agent == "" || *server == "" || tok == "" {
		return 2, errors.New("gate needs --agent, --server (or HOLDFAST_URL) and HOLDFAST_TOKEN")
	}
	q := url.Values{"agent": {*agent}}
	if *sev != "" {
		q.Set("severity", *sev)
	}
	req, err := http.NewRequestWithContext( //nolint:gosec // G704: the server URL is the operator's own control plane
		ctx, http.MethodGet, strings.TrimRight(*server, "/")+"/api/v1/gate?"+q.Encode(), nil)
	if err != nil {
		return 2, err
	}
	if req.URL.Scheme != "https" && !isLoopback(req.URL.Hostname()) {
		fmt.Fprintln(os.Stderr, "warning: sending HOLDFAST_TOKEN over plain http to "+term(req.URL.Host, true)+"; use https outside a trusted network")
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	// no redirects: the bearer token must only ever go to the URL the operator gave
	hc := &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := hc.Do(req) //nolint:gosec // G704: see above
	if err != nil {
		return 2, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return 2, fmt.Errorf("control plane returned %s: %s", resp.Status, term(strings.TrimSpace(string(b)), true))
	}
	var d gateResult
	if err := json.Unmarshal(b, &d); err != nil {
		return 2, err
	}
	verdict := "ALLOWED"
	if !d.Allowed {
		verdict = "BLOCKED"
	}
	fmt.Printf("%s %s: %s\n", verdict, term(*agent, true), term(strings.Join(d.Reasons, "; "), true))
	if *summary || *prComment {
		publishSummary(ctx, *agent, gateSummary(*agent, *server, &d), *prComment)
	}
	if !d.Allowed && d.Mode != "warn" {
		return 1, nil
	}
	return 0, nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
