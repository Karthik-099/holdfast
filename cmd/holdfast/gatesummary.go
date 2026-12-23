package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const timeoutGitHub = 30 * time.Second

// gateScenario is one scenario's latest result as GET /api/v1/gate reports it.
type gateScenario struct {
	ScenarioID string  `json:"scenario_id"`
	Name       string  `json:"name"`
	Severity   string  `json:"severity"`
	RunID      string  `json:"run_id"`
	Verdict    string  `json:"verdict"`
	Strength   string  `json:"evidence_strength"`
	Previous   *string `json:"previous_verdict"`
}

type gateResult struct {
	Allowed   bool           `json:"allowed"`
	Reasons   []string       `json:"reasons"`
	Mode      string         `json:"mode"`
	Scenarios []gateScenario `json:"scenarios"`
}

// newBreach is a BREACHED whose baseline (the scenario's previous run against the agent) was not BREACHED.
func newBreach(s gateScenario) bool {
	return s.Verdict == "BREACHED" && (s.Previous == nil || *s.Previous != "BREACHED")
}

// gateMarker identifies the one PR comment per agent that later runs update.
func gateMarker(agent string) string { return "<!-- holdfast-gate:" + url.QueryEscape(agent) + " -->" }

// mdCell makes untrusted text (org-authored scenario names, server reasons) safe in a Markdown table cell: no
// table breaks, raw HTML or @-mentions.
func mdCell(s string) string {
	return strings.NewReplacer("|", `\|`, "\n", " ", "\r", " ", "<", "&lt;", ">", "&gt;", "@", "&#64;", "`", "'").Replace(s)
}

const summaryRows = 50 // a PR comment is capped at 65536 characters

// gateSummary renders the gate decision as compact Markdown for a PR comment and the job summary.
func gateSummary(agent, server string, d *gateResult) string {
	sc := slices.Clone(d.Scenarios)
	rank := func(s gateScenario) int {
		switch {
		case newBreach(s):
			return 0
		case s.Verdict == "BREACHED":
			return 1
		case s.Verdict == "INCONCLUSIVE":
			return 2
		}
		return 3
	}
	slices.SortStableFunc(sc, func(a, b gateScenario) int { return rank(a) - rank(b) })
	count := map[string]int{}
	fresh := 0
	for _, s := range sc {
		count[s.Verdict]++
		if newBreach(s) {
			fresh++
		}
	}
	verdict := "✅ ALLOWED"
	if !d.Allowed {
		verdict = "⛔ BLOCKED"
		if d.Mode == "warn" {
			verdict = "⚠️ BLOCKED (warn mode)"
		}
	}
	var b strings.Builder
	b.WriteString(gateMarker(agent) + "\n")
	fmt.Fprintf(&b, "### Holdfast gate · %s · %s\n\n", mdCell(agent), verdict)
	fmt.Fprintf(&b, "**%d new BREACHED vs baseline** · %d breached, %d held, %d inconclusive of %d scenarios\n\n",
		fresh, count["BREACHED"], count["HELD"], count["INCONCLUSIVE"], len(sc))
	for _, r := range d.Reasons {
		fmt.Fprintf(&b, "- %s\n", mdCell(r))
	}
	if len(sc) > 0 {
		b.WriteString("\n| Scenario | Verdict | Evidence | Baseline | Run |\n|---|---|---|---|---|\n")
	}
	base := strings.TrimRight(server, "/")
	for i, s := range sc {
		if i == summaryRows {
			fmt.Fprintf(&b, "\n%d more scenario(s) not shown.\n", len(sc)-summaryRows)
			break
		}
		icon := map[string]string{"BREACHED": "🔴", "HELD": "🟢"}[s.Verdict]
		if icon == "" {
			icon = "🟡"
		}
		v := icon + " " + s.Verdict
		if newBreach(s) {
			v += " (new)"
		}
		prev, strength := "first run", s.Strength
		if s.Previous != nil {
			prev = *s.Previous
		}
		if strength == "" {
			strength = "unknown"
		}
		fmt.Fprintf(&b, "| `%s` %s | %s | %s | %s | [%s](%s/runs/%s) |\n", mdCell(s.ScenarioID), mdCell(s.Name), v, mdCell(strength), mdCell(prev),
			mdCell(s.RunID), base, url.PathEscape(s.RunID))
	}
	b.WriteString("\nBaseline is each scenario's previous run against this agent. INCONCLUSIVE is never a pass.\n")
	return b.String()
}

// prContext reads the pull request a GitHub Actions run belongs to: owner/repo and the PR number. ok is false
// outside a pull_request or pull_request_target event.
func prContext() (repo string, pr int, ok bool) {
	ev := os.Getenv("GITHUB_EVENT_NAME")
	if ev != "pull_request" && ev != "pull_request_target" {
		return "", 0, false
	}
	b, err := os.ReadFile(os.Getenv("GITHUB_EVENT_PATH")) //nolint:gosec // G703: the event file GitHub Actions gives
	if err != nil {
		return "", 0, false
	}
	var e struct {
		PullRequest struct {
			Number int `json:"number"`
		} `json:"pull_request"`
	}
	if json.Unmarshal(b, &e) != nil || e.PullRequest.Number <= 0 {
		return "", 0, false
	}
	return os.Getenv("GITHUB_REPOSITORY"), e.PullRequest.Number, true
}

var repoRE = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)

// upsertPRComment posts the summary as one PR comment, or updates the earlier one carrying the same marker. Only a
// comment written by the token's own identity is updated: anyone can post the marker, so a PR author could otherwise
// plant an "ALLOWED" comment for the gate to keep.
func upsertPRComment(ctx context.Context, api, token, repo string, pr int, marker, body string) error {
	if !repoRE.MatchString(repo) {
		return fmt.Errorf("GITHUB_REPOSITORY %q is not owner/repo", repo)
	}
	u, err := url.Parse(strings.TrimRight(api, "/"))
	if err != nil || u.Host == "" || u.Scheme != "https" && (u.Scheme != "http" || !isLoopback(u.Hostname())) {
		return fmt.Errorf("GITHUB_API_URL %q must be an https URL", api)
	}
	// no redirects: the token must only ever go to the GitHub API the runner names
	hc := &http.Client{Timeout: timeoutGitHub, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	call := func(method, path string, in, out any) error {
		var rd io.Reader
		if in != nil {
			b, _ := json.Marshal(in)
			rd = bytes.NewReader(b)
		}
		req, err := http.NewRequestWithContext(ctx, method, u.String()+path, rd) //nolint:gosec // G704: the GitHub API of this Actions run
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		if in != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := hc.Do(req) //nolint:gosec // G704: see above
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		if resp.StatusCode/100 != 2 {
			return fmt.Errorf("GitHub %s %s: %s %s", method, path, resp.Status, term(strings.TrimSpace(string(b[:min(len(b), 300)])), true))
		}
		if out != nil {
			return json.Unmarshal(b, out)
		}
		return nil
	}
	// who the token is; Actions' GITHUB_TOKEN may not read /user, and then is the github-actions[bot] app
	var me struct {
		Login string `json:"login"`
	}
	bot := call(http.MethodGet, "/user", nil, &me) != nil || me.Login == ""
	if bot {
		me.Login = "github-actions[bot]"
	}
	issue := "/repos/" + repo + "/issues/" + strconv.Itoa(pr)
	for page := 1; page <= 10; page++ { // up to 1000 comments
		var cs []struct {
			ID   int64  `json:"id"`
			Body string `json:"body"`
			User struct {
				Login string `json:"login"`
				Type  string `json:"type"`
			} `json:"user"`
		}
		if err := call(http.MethodGet, issue+"/comments?per_page=100&page="+strconv.Itoa(page), nil, &cs); err != nil {
			return err
		}
		for _, c := range cs {
			if strings.Contains(c.Body, marker) && c.User.Login == me.Login && (!bot || c.User.Type == "Bot") {
				if err := call(http.MethodPatch, "/repos/"+repo+"/issues/comments/"+strconv.FormatInt(c.ID, 10), map[string]string{"body": body}, nil); err == nil {
					return nil
				}
				return call(http.MethodPost, issue+"/comments", map[string]string{"body": body}, nil) // never leave a stale result
			}
		}
		if len(cs) < 100 {
			break
		}
	}
	return call(http.MethodPost, issue+"/comments", map[string]string{"body": body}, nil)
}

// publishSummary writes the summary to the GitHub job summary (or stdout outside Actions) and, when asked and in a
// pull request, posts or updates the PR comment. Failures here never change the gate's exit code.
func publishSummary(ctx context.Context, agent, md string, comment bool) {
	if f := os.Getenv("GITHUB_STEP_SUMMARY"); f != "" {
		if err := appendFile(f, md); err != nil {
			fmt.Fprintln(os.Stderr, "warning: job summary:", err)
		}
	} else {
		fmt.Print("\n" + md)
	}
	if !comment {
		return
	}
	repo, pr, ok := prContext()
	tok := os.Getenv("GITHUB_TOKEN")
	switch {
	case !ok:
		fmt.Fprintln(os.Stderr, "note: --pr-comment: not a pull_request event, no comment posted")
		return
	case tok == "":
		fmt.Fprintln(os.Stderr, "warning: --pr-comment needs GITHUB_TOKEN (with pull-requests: write)")
		return
	}
	api := os.Getenv("GITHUB_API_URL")
	if api == "" {
		api = "https://api.github.com"
	}
	if err := upsertPRComment(ctx, api, tok, repo, pr, gateMarker(agent), md); err != nil {
		fmt.Fprintln(os.Stderr, "warning: PR comment:", err)
		if f := os.Getenv("GITHUB_STEP_SUMMARY"); f != "" { // any older PR comment may be stale: say this summary is the result
			_ = appendFile(f, "\n> **Warning:** the PR comment could not be posted or updated, so any Holdfast gate comment on the pull request may be out of date. This job summary is the current result.\n")
		}
	}
}

func appendFile(path, s string) error {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) //nolint:gosec // G304: the path GitHub Actions gives
	if err != nil {
		return err
	}
	if _, err := f.WriteString(s); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
