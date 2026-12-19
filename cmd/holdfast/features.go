package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"text/tabwriter"
)

const featuresUsage = `holdfast features: turn optional features on or off for your org (HOLDFAST_URL + HOLDFAST_TOKEN; changes need an admin)

  holdfast features [list]
  holdfast features enable KEY [--password-stdin]
  holdfast features disable KEY [--password-stdin]
  holdfast features role KEY ROLE [--password-stdin]   lowest role that may use it: viewer, operator, approver or admin

Changes need step-up: an API token passes your password with --password-stdin.
`

func cmdFeatures(ctx context.Context, args []string) (int, error) {
	if len(args) > 0 && (args[0] == "-h" || args[0] == "--help" || args[0] == "help") {
		fmt.Fprint(os.Stderr, featuresUsage)
		return 0, nil
	}
	api, err := newAPI()
	if err != nil {
		return 2, err
	}
	if len(args) == 0 || args[0] == "list" {
		var fs []struct {
			Key, Group, Description string
			Enabled, Locked, Core   bool
			MinRole                 string `json:"min_role"`
		}
		if err := api.call(ctx, http.MethodGet, "/api/v1/features", nil, &fs); err != nil {
			return 2, err
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		_, _ = fmt.Fprintln(w, "GROUP\tKEY\tSTATE\tMIN ROLE\tDESCRIPTION")
		for _, f := range fs {
			state := map[bool]string{true: "on", false: "off"}[f.Enabled]
			switch {
			case f.Core:
				state = "core"
			case f.Locked:
				state = "locked"
			}
			_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", term(f.Group, true), term(f.Key, true), state, term(f.MinRole, true), term(f.Description, true))
		}
		return 0, w.Flush()
	}
	body := map[string]any{}
	var rest []string
	switch {
	case (args[0] == "enable" || args[0] == "disable") && len(args) >= 2:
		body["enabled"], rest = args[0] == "enable", args[2:]
	case args[0] == "role" && len(args) >= 3:
		body["min_role"], rest = args[2], args[3:]
	default:
		fmt.Fprint(os.Stderr, featuresUsage)
		return 2, nil
	}
	key := args[1]
	fs := flag.NewFlagSet("features "+args[0], flag.ContinueOnError)
	pwStdin := fs.Bool("password-stdin", false, "read your password from stdin as step-up")
	if err := fs.Parse(rest); err != nil {
		return 2, err
	}
	su, err := stepUpPassword(*pwStdin)
	if err != nil {
		return 2, err
	}
	if su != nil {
		body["step_up"] = su
	}
	var out struct {
		Enabled bool
		MinRole string `json:"min_role"`
	}
	if err := api.call(ctx, http.MethodPut, "/api/v1/features/"+url.PathEscape(key), body, &out); err != nil {
		return 2, err
	}
	fmt.Printf("%s: %s, min role %s\n", term(key, true), map[bool]string{true: "on", false: "off"}[out.Enabled], term(out.MinRole, true))
	return 0, nil
}
