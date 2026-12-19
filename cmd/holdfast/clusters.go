package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"time"
)

type enrollToken struct {
	ClusterName string    `json:"cluster_name"`
	EnrollToken string    `json:"enroll_token"`
	ExpiresAt   time.Time `json:"expires_at"`
}

// printEnrollTokens shows one-time enrollment tokens with the commands that hand them to the runner.
func printEnrollTokens(toks []enrollToken) {
	for _, t := range toks {
		fmt.Printf("\nCluster %s: enrollment token (one-time, expires %s)\n  %s\n", term(t.ClusterName, true), t.ExpiresAt.Local().Format(time.RFC1123), t.EnrollToken)
		fmt.Printf("Kubernetes (Helm chart, enrollTokenSecret): the runner re-enrols by itself within about a minute\n"+
			"  kubectl -n holdfast create secret generic holdfast-runner-enroll --from-literal=token=%s --dry-run=client -o yaml | kubectl apply -f -\n", t.EnrollToken)
		fmt.Printf("Docker: recreate the container with the same state volume and HOLDFAST_ENROLL_TOKEN=%s\n", t.EnrollToken)
	}
}

// cmdClusters: `holdfast clusters reenroll <cluster>` mints a new one-time enrollment token for a cluster's runner.
func cmdClusters(ctx context.Context, args []string) (int, error) {
	const usage = "usage: holdfast clusters reenroll <cluster name or id> [--password-stdin] (HOLDFAST_URL, HOLDFAST_TOKEN)"
	if len(args) < 2 || args[0] != "reenroll" {
		return 2, errors.New(usage)
	}
	fs := flag.NewFlagSet("clusters reenroll", flag.ExitOnError)
	pwStdin := fs.Bool("password-stdin", false, "read your password from stdin as step-up")
	server := fs.String("server", os.Getenv("HOLDFAST_URL"), "control plane URL (HOLDFAST_URL)")
	name := args[1]
	_ = fs.Parse(args[2:])
	tok := os.Getenv("HOLDFAST_TOKEN")
	if *server == "" || tok == "" {
		return 2, errors.New(usage)
	}
	su, err := stepUpPassword(*pwStdin)
	if err != nil {
		return 2, err
	}
	id, err := resolveID(ctx, *server, tok, "clusters", name)
	if err != nil {
		return 2, err
	}
	in := map[string]any{}
	if su != nil {
		in["step_up"] = su
	}
	var t enrollToken
	if err := apiCall(ctx, http.MethodPost, *server, "/api/v1/clusters/"+url.PathEscape(id)+"/reenroll", tok, in, &t); err != nil {
		return 2, err
	}
	printEnrollTokens([]enrollToken{t})
	return 0, nil
}
