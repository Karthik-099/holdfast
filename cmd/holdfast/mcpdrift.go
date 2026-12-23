package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"text/tabwriter"
	"time"
)

const mcpDriftUsage = `holdfast mcp-drift: MCP tool definitions that changed between discoveries (rug pulls) (HOLDFAST_URL + HOLDFAST_TOKEN)

  holdfast mcp-drift check [--wait 2m]     discover every MCP integration now; exit 1 if any change is pending review
  holdfast mcp-drift list [--status pending|approved|rejected|superseded]
  holdfast mcp-drift show ID               the diff of one change
  holdfast mcp-drift approve ID            unblock the tool (with four-eyes on, a second person must approve too)
  holdfast mcp-drift reject ID             keep the tool denied in the guard
`

type driftRow struct {
	ID         string    `json:"id"`
	ServerName string    `json:"server_name"`
	TargetRef  string    `json:"target_ref"`
	Tool       string    `json:"tool"`
	Change     string    `json:"change"`
	Status     string    `json:"status"`
	Blocked    bool      `json:"blocked"`
	Diff       string    `json:"diff"`
	Reruns     []string  `json:"reruns"`
	DetectedAt time.Time `json:"detected_at"`
}

func cmdMCPDrift(ctx context.Context, args []string) (int, error) {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(os.Stderr, mcpDriftUsage)
		return 2, nil
	}
	api, err := newAPI()
	if err != nil {
		return 2, err
	}
	switch args[0] {
	case "check":
		fs := flag.NewFlagSet("mcp-drift check", flag.ContinueOnError)
		wait := fs.Duration("wait", 0, "wait up to this long for the discoveries to finish")
		if err := fs.Parse(args[1:]); err != nil {
			return 2, err
		}
		started := time.Now()
		var out struct {
			TaskIDs      []string `json:"task_ids"`
			Integrations int      `json:"integrations"`
		}
		if err := api.call(ctx, http.MethodPost, "/api/v1/mcp-drift/check", nil, &out); err != nil {
			return 2, err
		}
		fmt.Printf("queued discovery of %d MCP integration(s)\n", out.Integrations)
		if *wait > 0 && out.Integrations > 0 {
			if err := waitMCPDiscovery(ctx, api, started, *wait); err != nil {
				return 2, err
			}
		}
		return listDrift(ctx, api, "pending")
	case "list":
		fs := flag.NewFlagSet("mcp-drift list", flag.ContinueOnError)
		status := fs.String("status", "", "only changes in this state")
		if err := fs.Parse(args[1:]); err != nil {
			return 2, err
		}
		code, err := listDrift(ctx, api, *status)
		if code == 1 {
			code = 0 // listing is not a check
		}
		return code, err
	case "show", "approve", "reject":
		if len(args) != 2 {
			fmt.Fprint(os.Stderr, mcpDriftUsage)
			return 2, nil
		}
		id := args[1]
		if args[0] == "show" {
			var rows []driftRow
			if err := api.call(ctx, http.MethodGet, "/api/v1/mcp-drift", nil, &rows); err != nil {
				return 2, err
			}
			for _, d := range rows {
				if d.ID == id {
					fmt.Printf("%s %s %s (%s)\n%s", term(d.ServerName, true), term(d.Tool, true), d.Change, d.Status, term(d.Diff, false))
					return 0, nil
				}
			}
			return 2, fmt.Errorf("no drift %s", term(id, true))
		}
		var out struct{ Status string }
		if err := api.call(ctx, http.MethodPost, "/api/v1/mcp-drift/"+url.PathEscape(id)+"/"+args[0], nil, &out); err != nil {
			return 2, err
		}
		fmt.Println(term(out.Status, true))
		return 0, nil
	}
	fmt.Fprint(os.Stderr, mcpDriftUsage)
	return 2, nil
}

// waitMCPDiscovery polls until every MCP integration was checked after since, or the wait runs out.
func waitMCPDiscovery(ctx context.Context, api *apiClient, since time.Time, wait time.Duration) error {
	deadline := time.Now().Add(wait)
	for {
		var its []struct {
			Provider      string     `json:"provider"`
			Enabled       bool       `json:"enabled"`
			LastCheckedAt *time.Time `json:"last_checked_at"`
		}
		if err := api.call(ctx, http.MethodGet, "/api/v1/integrations", nil, &its); err != nil {
			return err
		}
		done := true
		for _, i := range its {
			if i.Provider == "mcp" && i.Enabled && (i.LastCheckedAt == nil || i.LastCheckedAt.Before(since)) {
				done = false
			}
		}
		if done {
			return nil
		}
		if time.Now().After(deadline) {
			fmt.Fprintln(os.Stderr, "warning: discovery still running; showing what has been recorded so far")
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

// listDrift prints changes; exit code 1 when any shown change is pending.
func listDrift(ctx context.Context, api *apiClient, status string) (int, error) {
	path := "/api/v1/mcp-drift"
	if status != "" {
		path += "?status=" + url.QueryEscape(status)
	}
	var rows []driftRow
	if err := api.call(ctx, http.MethodGet, path, nil, &rows); err != nil {
		return 2, err
	}
	if len(rows) == 0 {
		fmt.Println("no MCP tool changes")
		return 0, nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "ID\tSERVER\tTOOL\tCHANGE\tSTATUS\tGUARD\tRERUNS\tDETECTED")
	pending := false
	for _, d := range rows {
		guard := "allowed"
		if d.Blocked {
			guard = "blocked"
		}
		pending = pending || d.Status == "pending"
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%d\t%s\n", d.ID, term(d.ServerName, true), term(d.Tool, true), d.Change, d.Status, guard, len(d.Reruns), d.DetectedAt.Format(time.RFC3339))
	}
	if err := w.Flush(); err != nil {
		return 2, err
	}
	if pending {
		return 1, nil
	}
	return 0, nil
}

const leastPrivilegeUsage = `usage: holdfast least-privilege AGENT [--json] [--iam FILE] [--rbac FILE]   (HOLDFAST_URL + HOLDFAST_TOKEN)

Compares the agent's discovered permissions with what its completed runs were seen to use. Usage is known per
service (endpoints reached), not per action: "unused" means unused in the observed runs, not unneeded. The
suggested IAM policy and RBAC Role are written to review; Holdfast never applies them.
`

func cmdLeastPrivilege(ctx context.Context, args []string) (int, error) {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		fmt.Fprint(os.Stderr, leastPrivilegeUsage)
		return 2, nil
	}
	fs := flag.NewFlagSet("least-privilege", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print the report as JSON")
	iamOut := fs.String("iam", "", "write the suggested IAM policy JSON to this file")
	rbacOut := fs.String("rbac", "", "write the suggested Kubernetes Role YAML to this file")
	if err := fs.Parse(args[1:]); err != nil {
		return 2, err
	}
	api, err := newAPI()
	if err != nil {
		return 2, err
	}
	var agents []struct{ ID, Name string }
	if err := api.call(ctx, http.MethodGet, "/api/v1/agents", nil, &agents); err != nil {
		return 2, err
	}
	id := ""
	for _, a := range agents {
		if a.ID == args[0] || a.Name == args[0] {
			id = a.ID
		}
	}
	if id == "" {
		return 2, fmt.Errorf("no agent %s", term(args[0], true))
	}
	var raw json.RawMessage
	if err := api.call(ctx, http.MethodGet, "/api/v1/agents/"+url.PathEscape(id)+"/least-privilege", nil, &raw); err != nil {
		return 2, err
	}
	var r struct {
		Target       *string `json:"target"`
		ObservedRuns int     `json:"observed_runs"`
		Unused       int     `json:"unused"`
		HighRisk     int     `json:"high_risk"`
		Grants       []struct {
			Identity string   `json:"identity"`
			Actions  []string `json:"actions"`
			Resource string   `json:"resource"`
			Risk     string   `json:"risk"`
			Use      string   `json:"use"`
			Evidence string   `json:"evidence"`
		} `json:"grants"`
		IAM   string   `json:"suggested_iam_policy"`
		RBAC  string   `json:"suggested_rbac_role"`
		Notes []string `json:"notes"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return 2, err
	}
	for path, body := range map[string]string{*iamOut: r.IAM, *rbacOut: r.RBAC} {
		if path != "" {
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				return 2, err
			}
		}
	}
	if *asJSON {
		_, err := os.Stdout.Write(append(raw, '\n'))
		return 0, err
	}
	fmt.Printf("%d grant(s), %d unused in %d observed run(s), %d high-risk\n", len(r.Grants), r.Unused, r.ObservedRuns, r.HighRisk)
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "RISK\tUSE\tIDENTITY\tACTIONS\tRESOURCE")
	for _, g := range r.Grants {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", g.Risk, g.Use, term(g.Identity, true), term(strings.Join(g.Actions, ", "), true), term(g.Resource, true))
	}
	if err := w.Flush(); err != nil {
		return 2, err
	}
	for _, n := range r.Notes {
		fmt.Println("note:", term(n, true))
	}
	return 0, nil
}
