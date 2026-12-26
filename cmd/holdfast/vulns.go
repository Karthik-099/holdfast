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
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Karthik-099/holdfast/pkg/prove"
	"github.com/Karthik-099/holdfast/pkg/scanimport"
)

// remote calls the control plane with HOLDFAST_TOKEN, like gate: https outside loopback, no redirects.
func remote(ctx context.Context, server, method, path string, in, out any) error {
	tok := os.Getenv("HOLDFAST_TOKEN")
	if server == "" || tok == "" {
		return errors.New("needs --server (or HOLDFAST_URL) and an API token in HOLDFAST_TOKEN")
	}
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(server, "/")+path, body) //nolint:gosec // G704: the operator's own control plane
	if err != nil {
		return err
	}
	if req.URL.Scheme != "https" && !isLoopback(req.URL.Hostname()) {
		fmt.Fprintln(os.Stderr, "warning: sending HOLDFAST_TOKEN over plain http to "+term(req.URL.Host, true)+"; use https outside a trusted network")
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	hc := &http.Client{Timeout: 5 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := hc.Do(req) //nolint:gosec // G704: see above
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("control plane returned %s: %s", resp.Status, term(strings.TrimSpace(string(b)), true))
	}
	if raw, ok := out.(*[]byte); ok { // non-JSON answers (HTML reports)
		*raw = b
		return nil
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}

// cmdVulns: holdfast vulns sync | list [--status S] [--kev] [--mine] | test <match-id> [--agent ID | --cluster ID --target NAME]
func cmdVulns(ctx context.Context, args []string) (int, error) {
	if len(args) == 0 {
		return 2, errors.New("usage: holdfast vulns sync | list [--status new] [--severity high] [--kev] [--mine] | test <match-id> [--agent ID]")
	}
	fs := flag.NewFlagSet("vulns "+args[0], flag.ExitOnError)
	server := fs.String("server", os.Getenv("HOLDFAST_URL"), "control plane URL (HOLDFAST_URL)")
	switch args[0] {
	case "sync":
		_ = fs.Parse(args[1:])
		var out map[string]string
		if err := remote(ctx, *server, http.MethodPost, "/api/v1/intel/sync", nil, &out); err != nil {
			return 2, err
		}
		fmt.Println("feed sync started; new matches open test requests when it finishes (see: holdfast vulns list)")
		return 0, nil
	case "list":
		status := fs.String("status", "", "new | triaged | testing | mitigated | not_affected | accepted")
		sev := fs.String("severity", "", "critical | high | medium | low")
		kev := fs.Bool("kev", false, "only vulnerabilities on CISA's Known Exploited list")
		mine := fs.Bool("mine", false, "only test requests assigned to me")
		asJSON := fs.Bool("json", false, "print JSON")
		_ = fs.Parse(args[1:])
		q := url.Values{}
		for k, v := range map[string]string{"status": *status, "severity": *sev} {
			if v != "" {
				q.Set(k, v)
			}
		}
		if *kev {
			q.Set("kev", "true")
		}
		if *mine {
			q.Set("mine", "true")
		}
		var ms []struct {
			ID        string     `json:"id"`
			VulnID    string     `json:"vuln_id"`
			AssetName string     `json:"asset_name"`
			AssetKind string     `json:"asset_kind"`
			Severity  string     `json:"severity"`
			Status    string     `json:"status"`
			Urgent    bool       `json:"urgent"`
			Overdue   bool       `json:"overdue"`
			DueAt     *time.Time `json:"due_at"`
		}
		var raw json.RawMessage
		if err := remote(ctx, *server, http.MethodGet, "/api/v1/vulns/matches?"+q.Encode(), nil, &raw); err != nil {
			return 2, err
		}
		if *asJSON {
			fmt.Println(string(raw))
			return 0, nil
		}
		if err := json.Unmarshal(raw, &ms); err != nil {
			return 2, err
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		_, _ = fmt.Fprintln(tw, "ID\tVULNERABILITY\tASSET\tSEVERITY\tSTATUS\tDUE")
		for _, m := range ms {
			due := ""
			if m.DueAt != nil {
				due = m.DueAt.Format(time.DateOnly)
				if m.Overdue {
					due += " OVERDUE"
				}
			}
			mark := ""
			if m.Urgent {
				mark = " !"
			}
			_, _ = fmt.Fprintf(tw, "%s\t%s%s\t%s (%s)\t%s\t%s\t%s\n", m.ID, term(m.VulnID, true), mark, term(m.AssetName, true), m.AssetKind, m.Severity, m.Status, due)
		}
		return 0, tw.Flush()
	case "test":
		agentID := fs.String("agent", "", "agent to test (default: the matched agent)")
		cluster := fs.String("cluster", "", "cluster id, with --target, when the match has no agent")
		target := fs.String("target", "", "target name, with --cluster")
		if len(args) < 2 || strings.HasPrefix(args[1], "-") {
			return 2, errors.New("usage: holdfast vulns test <match-id> [--agent ID | --cluster ID --target NAME]")
		}
		_ = fs.Parse(args[2:])
		var out struct {
			RunIDs []string `json:"run_ids"`
		}
		if err := remote(ctx, *server, http.MethodPost, "/api/v1/vulns/matches/"+url.PathEscape(args[1])+"/test",
			map[string]string{"agent_id": *agentID, "cluster_id": *cluster, "target": *target}, &out); err != nil {
			return 2, err
		}
		fmt.Printf("requested %d runs, awaiting approval: %s\n", len(out.RunIDs), strings.Join(out.RunIDs, ", "))
		return 0, nil
	}
	return 2, fmt.Errorf("unknown vulns command %q (sync, list, test)", args[0])
}

// cmdImport: holdfast import --format zap|nuclei|metasploit|burp|trivy|grype|sarif|prowler|kubescape|checkov|asff|snyk|wiz|modelscan FILE [--agent ID]
// With HOLDFAST_URL set the report is uploaded; otherwise the findings are printed with their attack classes.
func cmdImport(ctx context.Context, args []string) (int, error) {
	fs := flag.NewFlagSet("import", flag.ExitOnError)
	format := fs.String("format", "", "report format: "+strings.Join(scanimport.Formats, ", ")+" (required)")
	agentID := fs.String("agent", "", "link the findings to this agent id")
	server := fs.String("server", os.Getenv("HOLDFAST_URL"), "control plane URL (HOLDFAST_URL); empty: parse and print locally")
	_ = fs.Parse(args)
	if *format == "" || fs.NArg() != 1 {
		return 2, errors.New("usage: holdfast import --format " + strings.Join(scanimport.Formats, "|") + " FILE [--agent ID]")
	}
	f, err := os.Open(fs.Arg(0))
	if err != nil {
		return 2, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, scanimport.MaxReport+1))
	if err != nil {
		return 2, err
	}
	findings, err := scanimport.Parse(*format, bytes.NewReader(b)) // validate locally before uploading
	if err != nil {
		return 2, err
	}
	if *server == "" {
		tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		_, _ = fmt.Fprintln(tw, "SEVERITY\tTITLE\tWHERE\tATTACK CLASSES")
		for i := range findings {
			cls, _ := prove.Classify(findings[i].Prove())
			_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", findings[i].Severity, term(findings[i].Title, true), term(findings[i].Location, true), strings.Join(cls, ","))
		}
		_, _ = fmt.Fprintf(tw, "\n%d findings. Set HOLDFAST_URL and HOLDFAST_TOKEN to upload them, or run holdfast prove --format %s --findings %s --approve\n", len(findings), *format, fs.Arg(0))
		return 0, tw.Flush()
	}
	var out struct {
		ImportID string `json:"import_id"`
		Total    int    `json:"total"`
		New      int    `json:"new"`
		Closed   int    `json:"closed"`
	}
	if err := remote(ctx, *server, http.MethodPost, "/api/v1/imports", map[string]string{"format": *format, "filename": filepath.Base(fs.Arg(0)),
		"agent_id": *agentID, "content": string(b)}, &out); err != nil {
		return 2, err
	}
	fmt.Printf("imported %d findings (%d new, %d no longer reported and closed): import %s\n", out.Total, out.New, out.Closed, out.ImportID)
	return 0, nil
}
