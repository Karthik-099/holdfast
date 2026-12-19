package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/internal/guard"
)

// apiCall sends one JSON request to the control plane. No redirects: the token only goes to the URL given.
func apiCall(ctx context.Context, method, server, path, token string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(server, "/")+path, body) //nolint:gosec // G704: the operator's own control plane
	if err != nil {
		return err
	}
	if req.URL.Scheme != "https" && !isLoopback(req.URL.Hostname()) {
		fmt.Fprintln(os.Stderr, "warning: sending credentials over plain http to "+term(req.URL.Host, true)+"; use https outside a trusted network")
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	hc := &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := hc.Do(req) //nolint:gosec // G704: see above
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode >= 300 {
		var e struct{ Error string }
		_ = json.Unmarshal(b, &e)
		if strings.HasPrefix(e.Error, "step-up required") {
			e.Error += " (from the CLI: add --password-stdin and pipe your password)"
		}
		return fmt.Errorf("control plane returned %s: %s", resp.Status, term(e.Error, true))
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}

type haltOut struct {
	ID          string          `json:"id"`
	ScopeKind   string          `json:"scope_kind"`
	ScopeName   string          `json:"scope_name"`
	Level       int             `json:"level"`
	RunsAborted int             `json:"runs_aborted"`
	ResumedAt   *string         `json:"resumed_at"`
	Report      json.RawMessage `json:"report"`
}

// resolveID maps a name or id to an id through a list endpoint (clusters, agents).
func resolveID(ctx context.Context, server, token, list, v string) (string, error) {
	var items []struct{ ID, Name string }
	if err := apiCall(ctx, http.MethodGet, server, "/api/v1/"+list, token, nil, &items); err != nil {
		return "", err
	}
	for _, it := range items {
		if it.ID == v || it.Name == v {
			return it.ID, nil
		}
	}
	return "", fmt.Errorf("no %s named %q", strings.TrimSuffix(list, "s"), v)
}

func stepUpPassword(fromStdin bool) (map[string]string, error) {
	if !fromStdin {
		return nil, nil
	}
	pw, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && pw == "" {
		return nil, errors.New("--password-stdin: no password on stdin")
	}
	return map[string]string{"password": strings.TrimRight(pw, "\r\n")}, nil
}

// cmdHalt is the CLI kill switch. With HOLDFAST_BREAKGLASS_TOKEN set it uses an offline break-glass token instead
// of HOLDFAST_TOKEN (scope ids, not names, since nothing can be listed without signing in).
func cmdHalt(ctx context.Context, args []string) (int, error) {
	fs := flag.NewFlagSet("halt", flag.ExitOnError)
	cluster := fs.String("cluster", "", "halt one cluster (name or id)")
	agent := fs.String("agent", "", "halt one agent (name or id)")
	scen := fs.String("scenario", "", "halt one scenario (id)")
	level := fs.Int("level", 1, "1 stop attacks; 2 also revoke runner tokens in scope; 3 also make guards deny every tool call")
	reason := fs.String("reason", "", "why (required)")
	drill := fs.Bool("drill", false, "run a kill-switch drill on --cluster: measure how fast its runner acknowledges, then resume")
	pwStdin := fs.Bool("password-stdin", false, "read your password from stdin as step-up (levels 2-3, drills)")
	server := fs.String("server", os.Getenv("HOLDFAST_URL"), "control plane URL (HOLDFAST_URL)")
	_ = fs.Parse(args)
	tok, bg := os.Getenv("HOLDFAST_TOKEN"), os.Getenv("HOLDFAST_BREAKGLASS_TOKEN")
	if *server == "" || (tok == "" && bg == "") {
		return 2, errors.New("halt needs --server (or HOLDFAST_URL) and HOLDFAST_TOKEN or HOLDFAST_BREAKGLASS_TOKEN")
	}
	su, err := stepUpPassword(*pwStdin)
	if err != nil {
		return 2, err
	}
	if *drill {
		return runDrill(ctx, *server, tok, *cluster, su)
	}
	if strings.TrimSpace(*reason) == "" {
		return 2, errors.New("--reason is required")
	}
	if *level < 1 || *level > 3 {
		return 2, errors.New("--level must be 1, 2 or 3")
	}
	in := map[string]any{"scope_kind": "org", "level": *level, "reason": *reason}
	set := 0
	for kind, v := range map[string]string{"cluster": *cluster, "agent": *agent, "scenario": *scen} {
		if v == "" {
			continue
		}
		set++
		in["scope_kind"], in["scope_id"] = kind, v
		if bg == "" && kind != "scenario" {
			if in["scope_id"], err = resolveID(ctx, *server, tok, kind+"s", v); err != nil {
				return 2, err
			}
		}
	}
	if set > 1 {
		return 2, errors.New("give at most one of --cluster, --agent, --scenario")
	}
	var h haltOut
	if bg != "" {
		in["token"] = bg
		err = apiCall(ctx, http.MethodPost, *server, "/api/v1/halts/breakglass", "", in, &h)
	} else {
		if su != nil {
			in["step_up"] = su
		}
		err = apiCall(ctx, http.MethodPost, *server, "/api/v1/halts", tok, in, &h)
	}
	if err != nil {
		return 2, err
	}
	fmt.Printf("HALTED %s %s at level %d: %d run(s) aborted. Halt id %s\n", h.ScopeKind, term(h.ScopeName, true), h.Level, h.RunsAborted, h.ID)
	return 0, nil
}

func runDrill(ctx context.Context, server, tok, cluster string, su map[string]string) (int, error) {
	if cluster == "" || tok == "" {
		return 2, errors.New("--drill needs --cluster and HOLDFAST_TOKEN")
	}
	id, err := resolveID(ctx, server, tok, "clusters", cluster)
	if err != nil {
		return 2, err
	}
	in := map[string]any{"cluster_id": id}
	if su != nil {
		in["step_up"] = su
	}
	var h haltOut
	if err := apiCall(ctx, http.MethodPost, server, "/api/v1/halts/drill", tok, in, &h); err != nil {
		return 2, err
	}
	deadline := time.Now().Add(2 * time.Minute)
	for time.Now().Before(deadline) {
		var hs []haltOut
		if err := apiCall(ctx, http.MethodGet, server, "/api/v1/halts", tok, nil, &hs); err != nil {
			return 2, err
		}
		for _, x := range hs {
			if x.ID == h.ID && len(x.Report) > 0 && string(x.Report) != "null" {
				var rep struct {
					LatencyMS int64 `json:"latency_ms"`
				}
				_ = json.Unmarshal(x.Report, &rep)
				fmt.Printf("DRILL PASSED: runner on %s acknowledged in %d ms (signed report on halt %s)\n", term(cluster, true), rep.LatencyMS, h.ID)
				return 0, nil
			}
		}
		select {
		case <-ctx.Done():
			return 2, ctx.Err()
		case <-time.After(time.Second):
		}
	}
	fmt.Printf("DRILL FAILED: no acknowledgement from %s within 2 minutes (halt %s)\n", term(cluster, true), h.ID)
	return 1, nil
}

// cmdResume asks to resume a halt, or (--approve) approves someone else's request: four-eyes.
func cmdResume(ctx context.Context, args []string) (int, error) {
	fs := flag.NewFlagSet("resume", flag.ExitOnError)
	approve := fs.Bool("approve", false, "approve another person's resume request")
	reenroll := fs.Bool("reenroll", false, "once resumed, issue new enrollment tokens for the runners a level 2 halt revoked and print them")
	reason := fs.String("reason", "", "why it is safe to resume")
	pwStdin := fs.Bool("password-stdin", false, "read your password from stdin as step-up")
	server := fs.String("server", os.Getenv("HOLDFAST_URL"), "control plane URL (HOLDFAST_URL)")
	_ = fs.Parse(args)
	id := fs.Arg(0)
	_ = fs.Parse(fs.Args()[min(1, fs.NArg()):])
	tok := os.Getenv("HOLDFAST_TOKEN")
	if id == "" || *server == "" || tok == "" {
		return 2, errors.New("usage: holdfast resume <halt-id> [--approve] [--reenroll] [--reason TEXT] [--password-stdin] (HOLDFAST_URL, HOLDFAST_TOKEN)")
	}
	su, err := stepUpPassword(*pwStdin)
	if err != nil {
		return 2, err
	}
	in := map[string]any{}
	if su != nil {
		in["step_up"] = su
	}
	path := "/api/v1/halts/" + url.PathEscape(id) + "/resume"
	if *approve {
		path = "/api/v1/halts/" + url.PathEscape(id) + "/approve"
	} else {
		in["reason"] = *reason
	}
	var h haltOut
	if err := apiCall(ctx, http.MethodPost, *server, path, tok, in, &h); err != nil {
		return 2, err
	}
	if h.ResumedAt == nil {
		fmt.Printf("RESUME REQUESTED for halt %s: a second person must run `holdfast resume %s --approve`\n", h.ID, h.ID)
		return 0, nil
	}
	fmt.Printf("RESUMED halt %s (%s %s)\n", h.ID, h.ScopeKind, term(h.ScopeName, true))
	if !*reenroll {
		if h.Level >= 2 {
			fmt.Printf("Runners this halt revoked stay revoked: `holdfast resume %s --approve --reenroll` or Kill switch > Re-enrol runners\n", h.ID)
		}
		return 0, nil
	}
	var re struct {
		Tokens  []enrollToken `json:"tokens"`
		Skipped []struct {
			ClusterName string `json:"cluster_name"`
			Reason      string `json:"reason"`
		} `json:"skipped"`
	}
	if err := apiCall(ctx, http.MethodPost, *server, "/api/v1/halts/"+url.PathEscape(h.ID)+"/reenroll", tok, map[string]any{"step_up": in["step_up"]}, &re); err != nil {
		return 2, err
	}
	printEnrollTokens(re.Tokens)
	for _, s := range re.Skipped {
		fmt.Printf("SKIPPED %s: %s\n", term(s.ClusterName, true), term(s.Reason, true))
	}
	return 0, nil
}

// pollGuardPolicy keeps g.DenyAll in step with the control plane's kill switch for agent. With failClosed, an
// unreachable control plane also denies.
func pollGuardPolicy(ctx context.Context, g *guard.Guard, server, token, agent string, every time.Duration, failClosed bool) {
	for {
		var pol struct {
			Mode          string   `json:"mode"`
			Reason        string   `json:"reason"`
			DenyTools     []string `json:"deny_tools"`
			BlockPatterns []string `json:"block_patterns"`
		}
		err := apiCall(ctx, http.MethodGet, server, "/api/v1/guard/policy?agent="+url.QueryEscape(agent), token, nil, &pol)
		if err == nil { // rules applied as fixes for breached findings; a failed poll keeps the last ones
			g.SetPolicy(guardRules(pol.DenyTools, pol.BlockPatterns))
		}
		deny := pol.Mode == "deny_all" || (err != nil && failClosed)
		if g.DenyAll.Swap(deny) != deny {
			fmt.Fprintf(os.Stderr, "holdfast guard: kill switch deny-all %v (%s)\n", deny, term(pol.Reason, true))
		}
		if err != nil && ctx.Err() == nil {
			fmt.Fprintln(os.Stderr, "holdfast guard: policy poll failed:", term(err.Error(), true))
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

// guardRules compiles the control plane's guard rules. A pattern that does not compile is dropped with a warning.
func guardRules(deny, patterns []string) *guard.Policy {
	p := &guard.Policy{DenyTools: deny}
	for _, x := range patterns {
		re, err := regexp.Compile(x)
		if err != nil {
			fmt.Fprintln(os.Stderr, "holdfast guard: ignoring block pattern:", term(err.Error(), true))
			continue
		}
		p.BlockPatterns = append(p.BlockPatterns, re)
	}
	return p
}
