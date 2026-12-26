package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
)

// cmdReport: holdfast report executive [--from DATE] [--to DATE] [-o FILE]. Dates are YYYY-MM-DD or RFC3339.
func cmdReport(ctx context.Context, args []string) (int, error) {
	if len(args) > 0 && args[0] == "coverage" {
		return cmdReportCoverage(ctx, args[1:])
	}
	if len(args) == 0 || args[0] != "executive" {
		return 2, errors.New("usage: holdfast report executive [--from DATE] [--to DATE] [-o report.html]\n" +
			"       holdfast report coverage --framework owasp-agentic [--format html|json|dsse] [-o FILE]")
	}
	fs := flag.NewFlagSet("report executive", flag.ContinueOnError)
	server := fs.String("server", os.Getenv("HOLDFAST_URL"), "control plane URL (HOLDFAST_URL)")
	from := fs.String("from", "", "start date (default: 30 days before --to)")
	to := fs.String("to", "", "end date, inclusive (default: now)")
	out := fs.String("o", "report.html", "output file, - for stdout")
	if err := fs.Parse(args[1:]); err != nil {
		return 2, err
	}
	q := url.Values{}
	if *from != "" {
		q.Set("from", *from)
	}
	if *to != "" {
		q.Set("to", *to)
	}
	var html []byte
	if err := remote(ctx, *server, "GET", "/api/v1/reports/executive?"+q.Encode(), nil, &html); err != nil {
		return 2, err
	}
	if *out == "-" {
		_, err := os.Stdout.Write(html)
		return 0, err
	}
	if err := os.WriteFile(*out, html, 0o600); err != nil {
		return 2, err
	}
	fmt.Fprintln(os.Stderr, "wrote", *out)
	return 0, nil
}
