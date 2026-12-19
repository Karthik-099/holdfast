package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/Karthik-099/holdfast/pkg/netpolicy"
)

// cmdNetpol: holdfast netpol export --format F (--file policy.json | --agent ID [--run RUN]) [--name N] [--namespace NS]
// A file is rendered offline; --agent fetches the agent's active policy (or the one a run was tested under, "the
// policy that held") from the control plane.
func cmdNetpol(ctx context.Context, args []string) (int, error) {
	if len(args) == 0 || args[0] != "export" {
		return 2, errors.New("usage: holdfast netpol export --format " + strings.Join(netpolicy.Formats, "|") + " (--file policy.json | --agent ID [--run RUN]) [--name NAME] [--namespace NS]")
	}
	fs := flag.NewFlagSet("netpol export", flag.ExitOnError)
	format := fs.String("format", "kubernetes", strings.Join(netpolicy.Formats, " | "))
	file := fs.String("file", "", "policy JSON ({\"rules\":[{\"action\":\"allow\",\"host\":\"api.example.com\",\"port\":443}]})")
	agentID := fs.String("agent", "", "agent id on the control plane (HOLDFAST_URL + HOLDFAST_TOKEN)")
	runID := fs.String("run", "", "with --agent: export the policy this run was tested under")
	name := fs.String("name", "agent", "workload name (app.kubernetes.io/name) for --file")
	ns := fs.String("namespace", "", "Kubernetes namespace")
	_ = fs.Parse(args[1:])
	if (*file == "") == (*agentID == "") {
		return 2, errors.New("give exactly one of --file or --agent")
	}
	if *file != "" {
		p, err := loadPolicy(*file)
		if err != nil {
			return 2, err
		}
		out, err := netpolicy.Render(p, *format, netpolicy.Target{Name: *name, Namespace: *ns})
		if err != nil {
			return 2, err
		}
		_, err = os.Stdout.Write(out)
		return 0, err
	}
	api, err := newAPI()
	if err != nil {
		return 2, err
	}
	q := url.Values{"format": {*format}, "namespace": {*ns}}
	if *runID != "" {
		q.Set("run", *runID)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, api.base+"/api/v1/agents/"+url.PathEscape(*agentID)+"/network-policy/export?"+q.Encode(), nil) //nolint:gosec // G704: the operator's own control plane
	if err != nil {
		return 2, err
	}
	req.Header.Set("Authorization", "Bearer "+api.token)
	resp, err := api.hc.Do(req) //nolint:gosec // G704: the operator's own control plane
	if err != nil {
		return 2, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode != http.StatusOK {
		return 2, fmt.Errorf("export: %s %s", resp.Status, term(string(b), true))
	}
	_, err = os.Stdout.Write(b)
	return 0, err
}

// runPolicy is the --network-policy of `holdfast run`, read by the egress gateway too.
var runPolicy *netpolicy.Policy

func loadPolicy(path string) (*netpolicy.Policy, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: the operator's own file
	if err != nil {
		return nil, err
	}
	var p netpolicy.Policy
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := p.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &p, nil
}
