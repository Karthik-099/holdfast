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
	"net/url"
	"os"
	"regexp"
	"strings"
	"text/tabwriter"
	"time"
)

const teamsUsage = `holdfast teams: teams and their members (HOLDFAST_URL + HOLDFAST_TOKEN; create and add need an admin token)

  holdfast teams [list]
  holdfast teams create NAME [--description TEXT]
  holdfast teams add TEAM-ID USER-ID ROLE      role: admin, approver, operator, viewer or auditor
`

const saUsage = `holdfast sa: service accounts and their scoped tokens (HOLDFAST_URL + HOLDFAST_TOKEN of an admin)

  holdfast sa list
  holdfast sa create NAME --role operator [--description TEXT]
  holdfast sa token SA-ID --scopes gate:read,runs:create [--name NAME] [--team ID] [--hours N | --days N] [--ip-allow CIDR,CIDR]

The token is printed once. Scopes: read, gate:read, runs:create, runs:read, findings:read, sightings:write,
canaries:generate, halts:create, vulns:read, scim.
`

// splitFirst lets the positional argument come before or after the flags: "create NAME --role x" or "create --role x NAME".
func splitFirst(fs *flag.FlagSet, args []string) (string, error) {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		if err := fs.Parse(args[1:]); err != nil {
			return "", err
		}
		return args[0], nil
	}
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	return fs.Arg(0), nil
}

func cmdTeams(ctx context.Context, args []string) (int, error) {
	if len(args) > 0 && (args[0] == "-h" || args[0] == "--help" || args[0] == "help") {
		fmt.Fprint(os.Stderr, teamsUsage)
		return 0, nil
	}
	api, err := newAPI()
	if err != nil {
		return 2, err
	}
	if len(args) == 0 || args[0] == "list" {
		var ts []struct {
			ID, Name, Source string
			Members, Agents  int
			MyRole           *string `json:"my_role"`
		}
		if err := api.call(ctx, http.MethodGet, "/api/v1/teams", nil, &ts); err != nil {
			return 2, err
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		_, _ = fmt.Fprintln(w, "NAME\tMEMBERS\tAGENTS\tSOURCE\tMY ROLE\tID")
		for _, t := range ts {
			role := "-"
			if t.MyRole != nil {
				role = *t.MyRole
			}
			_, _ = fmt.Fprintf(w, "%s\t%d\t%d\t%s\t%s\t%s\n", term(t.Name, true), t.Members, t.Agents, term(t.Source, true), term(role, true), t.ID)
		}
		return 0, w.Flush()
	}
	switch args[0] {
	case "create":
		fs := flag.NewFlagSet("teams create", flag.ContinueOnError)
		desc := fs.String("description", "", "what the team owns")
		name, err := splitFirst(fs, args[1:])
		if err != nil || name == "" {
			return 2, errors.New("usage: holdfast teams create NAME [--description TEXT]")
		}
		var out struct{ ID string }
		if err := api.call(ctx, http.MethodPost, "/api/v1/teams", map[string]string{"name": name, "description": *desc}, &out); err != nil {
			return 2, err
		}
		fmt.Printf("created team %s (%s)\n", term(name, true), out.ID)
		return 0, nil
	case "add":
		if len(args) != 4 {
			return 2, errors.New("usage: holdfast teams add TEAM-ID USER-ID ROLE")
		}
		path := "/api/v1/teams/" + url.PathEscape(args[1]) + "/members/" + url.PathEscape(args[2])
		if err := api.call(ctx, http.MethodPut, path, map[string]string{"role": args[3]}, nil); err != nil {
			return 2, err
		}
		fmt.Printf("%s is now %s in team %s\n", term(args[2], true), term(args[3], true), term(args[1], true))
		return 0, nil
	}
	fmt.Fprint(os.Stderr, teamsUsage)
	return 2, nil
}

func cmdSA(ctx context.Context, args []string) (int, error) {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(os.Stderr, saUsage)
		return 2, nil
	}
	api, err := newAPI()
	if err != nil {
		return 2, err
	}
	switch args[0] {
	case "list":
		var sas []struct {
			ID, Name, Role, Description string
			Tokens                      int
			Disabled                    bool
			LastUsedAt                  *time.Time `json:"last_used_at"`
		}
		if err := api.call(ctx, http.MethodGet, "/api/v1/service-accounts", nil, &sas); err != nil {
			return 2, err
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		_, _ = fmt.Fprintln(w, "NAME\tROLE\tTOKENS\tLAST USED\tID")
		for _, s := range sas {
			last := "-"
			if s.LastUsedAt != nil {
				last = s.LastUsedAt.Format(time.RFC3339)
			}
			_, _ = fmt.Fprintf(w, "%s\t%s\t%d\t%s\t%s\n", term(s.Name, true), term(s.Role, true), s.Tokens, last, s.ID)
		}
		return 0, w.Flush()
	case "create":
		fs := flag.NewFlagSet("sa create", flag.ContinueOnError)
		role := fs.String("role", "", "role: approver, operator, viewer or auditor (never admin)")
		desc := fs.String("description", "", "what it is for")
		name, err := splitFirst(fs, args[1:])
		if err != nil || name == "" || *role == "" {
			return 2, errors.New("usage: holdfast sa create NAME --role operator [--description TEXT]")
		}
		var out struct{ ID string }
		if err := api.call(ctx, http.MethodPost, "/api/v1/service-accounts", map[string]string{"name": name, "role": *role, "description": *desc}, &out); err != nil {
			return 2, err
		}
		fmt.Printf("created service account %s (%s)\nnext: holdfast sa token %s --scopes gate:read\n", term(name, true), out.ID, out.ID)
		return 0, nil
	case "token":
		fs := flag.NewFlagSet("sa token", flag.ContinueOnError)
		scopes := fs.String("scopes", "", "comma-separated scopes (required)")
		name := fs.String("name", "cli-"+time.Now().UTC().Format("20060102-150405"), "token name")
		team := fs.String("team", "", "bind the token to this team id")
		hours := fs.Int("hours", 0, "lifetime in hours")
		days := fs.Int("days", 0, "lifetime in days (default 30 when --hours is not set)")
		ipAllow := fs.String("ip-allow", "", "comma-separated CIDRs the token may be used from")
		id, err := splitFirst(fs, args[1:])
		if err != nil || id == "" || *scopes == "" {
			return 2, errors.New("usage: holdfast sa token SA-ID --scopes gate:read,runs:create [--team ID] [--hours N | --days N]")
		}
		if *hours == 0 && *days == 0 {
			*days = 30
		}
		body := map[string]any{"name": *name, "days": *days, "hours": *hours, "scopes": splitList(*scopes)}
		if *team != "" {
			body["team_id"] = *team
		}
		if *ipAllow != "" {
			body["ip_allow"] = splitList(*ipAllow)
		}
		var out struct {
			Token     string    `json:"token"`
			ExpiresAt time.Time `json:"expires_at"`
			Scopes    []string  `json:"scopes"`
		}
		if err := api.call(ctx, http.MethodPost, "/api/v1/service-accounts/"+url.PathEscape(id)+"/tokens", body, &out); err != nil {
			return 2, err
		}
		fmt.Fprintf(os.Stderr, "token for scopes %s, expires %s. It is shown once: store it in your CI secret store now.\n",
			term(strings.Join(out.Scopes, ","), true), out.ExpiresAt.Format(time.RFC3339))
		fmt.Println(out.Token) // alone on stdout so it can be piped into a secret store
		return 0, nil
	}
	fmt.Fprint(os.Stderr, saUsage)
	return 2, nil
}

func splitList(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

const loginUsage = `holdfast login --ci: swap this CI job's OIDC ID token for a short-lived Holdfast token (needs HOLDFAST_URL)

  holdfast login --ci [--rule NAME] [--audience holdfast] [--github-env]

GitHub Actions: give the job "permissions: id-token: write". GitLab: add an id_tokens entry named HOLDFAST_ID_TOKEN with
the audience (CI_JOB_JWT_V2 is used as a fallback). Prints "export HOLDFAST_TOKEN=...", or with --github-env appends it
to $GITHUB_ENV for later steps. On GitHub the token is masked in the log.
`

func cmdLogin(ctx context.Context, args []string) (int, error) {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	ci := fs.Bool("ci", false, "use the CI job's OIDC identity (GitHub Actions, GitLab)")
	rule := fs.String("rule", "", "the server's ci_trust rule to use (default: the first that matches)")
	aud := fs.String("audience", "holdfast", "audience to request in the CI ID token (must match the rule)")
	ghEnv := fs.Bool("github-env", false, "append HOLDFAST_TOKEN to $GITHUB_ENV instead of printing an export line")
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil || !*ci {
		fmt.Fprint(os.Stderr, loginUsage)
		return 2, nil
	}
	base := strings.TrimRight(os.Getenv("HOLDFAST_URL"), "/")
	u, err := url.Parse(base)
	if base == "" || err != nil || u.Host == "" {
		return 2, errors.New("set HOLDFAST_URL to the control plane, like https://holdfast.example.com")
	}
	if u.Scheme != "https" && !isLoopback(u.Hostname()) {
		return 2, errors.New("HOLDFAST_URL must be https: the CI identity token must not cross the network in clear text")
	}
	hc := &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	idTok, provider, err := ciIDToken(ctx, hc, *aud, os.Getenv)
	if err != nil {
		return 2, err
	}
	b, _ := json.Marshal(map[string]string{"token": idTok, "rule": *rule})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/api/v1/auth/token-exchange", bytes.NewReader(b)) //nolint:gosec // G704: the operator's own control plane
	if err != nil {
		return 2, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req) //nolint:gosec // G704: see above
	if err != nil {
		return 2, err
	}
	defer func() { _ = resp.Body.Close() }()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var out struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
		Scopes    []string  `json:"scopes"`
		Error     string    `json:"error"`
	}
	_ = json.Unmarshal(rb, &out)
	if resp.StatusCode >= 300 || out.Token == "" {
		if out.Error == "" {
			out.Error = resp.Status
		}
		return 2, fmt.Errorf("token exchange: %s (check the server's identity.ci_trust rules: issuer, audience and claims)", term(out.Error, true))
	}
	// the token lands in eval "$(holdfast login --ci)" and in $GITHUB_ENV: a quote, $( or newline from a hostile or
	// broken server would run commands or set other variables
	if !tokenShape.MatchString(out.Token) {
		return 2, errors.New("token exchange: the server returned a token with unexpected characters")
	}
	github := os.Getenv("GITHUB_ACTIONS") == "true"
	if github {
		// stderr: the runner reads workflow commands from both streams, and stdout may be captured by eval "$(holdfast login --ci)"
		fmt.Fprintln(os.Stderr, "::add-mask::"+out.Token)
	}
	fmt.Fprintf(os.Stderr, "signed in from %s: scopes %s, expires %s\n", provider, term(strings.Join(out.Scopes, ","), true), out.ExpiresAt.Format(time.RFC3339))
	if *ghEnv {
		path := os.Getenv("GITHUB_ENV")
		if path == "" {
			return 2, errors.New("--github-env: GITHUB_ENV is not set (not running in GitHub Actions?)")
		}
		f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0) //nolint:gosec // G304: the runner's own env file
		if err != nil {
			return 2, err
		}
		_, err = fmt.Fprintf(f, "HOLDFAST_TOKEN=%s\n", out.Token)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		return 0, err
	}
	fmt.Printf("export HOLDFAST_TOKEN=%s\n", out.Token)
	return 0, nil
}

var tokenShape = regexp.MustCompile(`^[A-Za-z0-9._~+/=-]+$`)

// ciIDToken finds this CI job's OIDC ID token: GitHub Actions asks the runner's token endpoint for one with the audience;
// GitLab provides it in an environment variable (id_tokens: HOLDFAST_ID_TOKEN, or the older CI_JOB_JWT_V2).
func ciIDToken(ctx context.Context, hc *http.Client, audience string, getenv func(string) string) (token, provider string, err error) {
	if reqURL, reqTok := getenv("ACTIONS_ID_TOKEN_REQUEST_URL"), getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN"); reqURL != "" && reqTok != "" {
		u, err := url.Parse(reqURL)
		if err != nil {
			return "", "", fmt.Errorf("ACTIONS_ID_TOKEN_REQUEST_URL: %w", err)
		}
		q := u.Query()
		q.Set("audience", audience)
		u.RawQuery = q.Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return "", "", err
		}
		req.Header.Set("Authorization", "bearer "+reqTok)
		resp, err := hc.Do(req) //nolint:gosec // G704: the runner's own token endpoint
		if err != nil {
			return "", "", fmt.Errorf("GitHub OIDC token request: %w", err)
		}
		defer func() { _ = resp.Body.Close() }()
		var out struct {
			Value string `json:"value"`
		}
		if resp.StatusCode != http.StatusOK {
			return "", "", fmt.Errorf("GitHub OIDC token request: %s (does the job have permissions: id-token: write?)", resp.Status)
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil || out.Value == "" {
			return "", "", errors.New("GitHub OIDC token request: no token in the response")
		}
		return out.Value, "GitHub Actions", nil
	}
	if t := getenv("HOLDFAST_ID_TOKEN"); t != "" {
		return t, "GitLab CI (HOLDFAST_ID_TOKEN)", nil
	}
	if t := getenv("CI_JOB_JWT_V2"); t != "" {
		return t, "GitLab CI (CI_JOB_JWT_V2)", nil
	}
	return "", "", errors.New("no CI identity found: on GitHub Actions grant \"permissions: id-token: write\"; on GitLab add id_tokens: HOLDFAST_ID_TOKEN: aud: holdfast")
}
