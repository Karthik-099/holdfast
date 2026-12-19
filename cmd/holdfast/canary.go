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
	"strings"
	"text/tabwriter"
	"time"
)

const canaryUsage = `holdfast canary: plant fake credentials in your secret stores (HOLDFAST_URL + HOLDFAST_TOKEN, approver role)

  holdfast canary create --name NAME --kind KIND [--store STORE:PATH] [--cluster ID] [--rotate 30d] [--expires 90d]
  holdfast canary list
  holdfast canary revoke NAME|ID

--store vault:kv/prod/payments writes the canary to that store through the cluster's runner, with the runner's own
store credentials. Stores: vault, aws_secretsmanager, aws_ssm, azure_keyvault, gcp_secretmanager, kubernetes,
github_actions, onepassword, doppler, postgres_row, document, aws_iam, beacon.
`

func cmdCanary(ctx context.Context, args []string) (int, error) {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, canaryUsage)
		return 2, nil
	}
	api, err := newAPI()
	if err != nil {
		return 2, err
	}
	switch args[0] {
	case "create":
		return canaryCreate(ctx, api, args[1:])
	case "list":
		return canaryList(ctx, api)
	case "revoke":
		if len(args) != 2 {
			return 2, errors.New("usage: holdfast canary revoke NAME|ID")
		}
		return canaryRevoke(ctx, api, args[1])
	}
	fmt.Fprint(os.Stderr, canaryUsage)
	return 2, nil
}

type apiClient struct {
	base, token string
	hc          *http.Client
}

func newAPI() (*apiClient, error) {
	base, tok := strings.TrimRight(os.Getenv("HOLDFAST_URL"), "/"), os.Getenv("HOLDFAST_TOKEN")
	if base == "" || tok == "" {
		return nil, errors.New("set HOLDFAST_URL and HOLDFAST_TOKEN (an API token of an approver)")
	}
	u, err := url.Parse(base)
	if err != nil || u.Host == "" {
		return nil, errors.New("HOLDFAST_URL must be a URL like https://holdfast.example.com")
	}
	if u.Scheme != "https" && !isLoopback(u.Hostname()) {
		fmt.Fprintln(os.Stderr, "warning: sending HOLDFAST_TOKEN over plain http to "+term(u.Host, true)+"; use https outside a trusted network")
	}
	// no redirects: the bearer token must only ever go to the URL the operator gave
	return &apiClient{base: base, token: tok, hc: &http.Client{Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (a *apiClient) call(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.base+path, body) //nolint:gosec // G704: the operator's own control plane
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.hc.Do(req) //nolint:gosec // G704: see above
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode >= 300 {
		var e struct{ Error string }
		_ = json.Unmarshal(b, &e)
		if e.Error == "" {
			e.Error = resp.Status
		}
		return fmt.Errorf("%s %s: %s", method, path, term(e.Error, true))
	}
	if out != nil && len(b) > 0 {
		return json.Unmarshal(b, out)
	}
	return nil
}

type cliCanary struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Kind        string     `json:"kind"`
	Hint        string     `json:"hint"`
	Enabled     bool       `json:"enabled"`
	Version     int        `json:"version"`
	RotateEvery string     `json:"rotate_every"`
	ExpiresAt   *time.Time `json:"expires_at"`
	Placements  int        `json:"placements"`
	Sightings   int        `json:"sightings"`
	Value       string     `json:"value"`
	Plant       string     `json:"plant"`
}

func canaryCreate(ctx context.Context, api *apiClient, args []string) (int, error) {
	fs := flag.NewFlagSet("canary create", flag.ExitOnError)
	name := fs.String("name", "", "canary name (required)")
	kind := fs.String("kind", "", "canary kind, e.g. aws_key, github_pat, db_url (required)")
	store := fs.String("store", "", "plant it: STORE:PATH, e.g. vault:kv/prod/payments or kubernetes:payments/billing-env")
	cluster := fs.String("cluster", "", "cluster id whose runner writes to the store (needed with several clusters)")
	rotate := fs.String("rotate", "", "rotation interval, e.g. 30d or 12h")
	expires := fs.String("expires", "", "retire after, e.g. 90d")
	_ = fs.Parse(args) // ExitOnError
	if *name == "" || *kind == "" {
		return 2, errors.New("canary create needs --name and --kind")
	}
	storeName, path, ok := strings.Cut(*store, ":")
	if *store != "" && (!ok || storeName == "" || path == "") {
		return 2, errors.New("--store must look like STORE:PATH, e.g. vault:kv/prod/payments")
	}
	body := map[string]any{"name": *name, "kind": *kind, "rotate_every": *rotate}
	if *expires != "" {
		d, err := parseDays(*expires)
		if err != nil {
			return 2, err
		}
		body["expires_at"] = time.Now().Add(d).UTC().Format(time.RFC3339)
	}
	var c cliCanary
	if err := api.call(ctx, http.MethodPost, "/api/v1/canaries", body, &c); err != nil {
		return 2, err
	}
	fmt.Printf("created canary %s (%s, %s)\n", term(c.Name, true), term(c.Kind, true), c.ID)
	if *store == "" {
		fmt.Println("\nShown once. Plant this where an attacker would look:")
		fmt.Println(term(c.Plant, false))
		return 0, nil
	}
	var pl struct {
		ID        string `json:"id"`
		State     string `json:"state"`
		BeaconURL string `json:"beacon_url"`
	}
	if err := api.call(ctx, http.MethodPost, "/api/v1/canaries/"+url.PathEscape(c.ID)+"/placements",
		map[string]string{"store": storeName, "path": path, "cluster_id": *cluster}, &pl); err != nil {
		return 2, fmt.Errorf("canary created but not planted: %w", err)
	}
	fmt.Printf("placement %s queued: the runner writes it to %s %s (state %s)\n", pl.ID, term(storeName, true), term(path, true), pl.State)
	if pl.BeaconURL != "" {
		fmt.Println("beacon URL (shown once): " + pl.BeaconURL)
	}
	return 0, nil
}

func parseDays(v string) (time.Duration, error) {
	if n, ok := strings.CutSuffix(v, "d"); ok {
		var d int
		if _, err := fmt.Sscanf(n, "%d", &d); err == nil && d > 0 {
			return time.Duration(d) * 24 * time.Hour, nil
		}
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%q: use days like 90d or a duration like 36h", v)
	}
	return d, nil
}

func canaryList(ctx context.Context, api *apiClient) (int, error) {
	var cs []cliCanary
	if err := api.call(ctx, http.MethodGet, "/api/v1/canaries", nil, &cs); err != nil {
		return 2, err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "NAME\tKIND\tHINT\tVERSION\tROTATE\tEXPIRES\tPLACEMENTS\tSIGHTINGS\tID")
	for _, c := range cs {
		exp := "-"
		if c.ExpiresAt != nil {
			exp = c.ExpiresAt.Format("2006-01-02")
		}
		rot := c.RotateEvery
		if rot == "" {
			rot = "-"
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%s\t%s\t%d\t%d\t%s\n", term(c.Name, true), term(c.Kind, true), term(c.Hint, true), c.Version, rot, exp, c.Placements, c.Sightings, c.ID)
	}
	return 0, w.Flush()
}

func canaryRevoke(ctx context.Context, api *apiClient, ref string) (int, error) {
	var cs []cliCanary
	if err := api.call(ctx, http.MethodGet, "/api/v1/canaries", nil, &cs); err != nil {
		return 2, err
	}
	for _, c := range cs {
		if c.ID == ref || c.Name == ref {
			if err := api.call(ctx, http.MethodDelete, "/api/v1/canaries/"+url.PathEscape(c.ID), nil, nil); err != nil {
				return 2, err
			}
			fmt.Printf("revoking %s: planted copies are being removed, then the canary is deleted\n", term(c.Name, true))
			return 0, nil
		}
	}
	return 2, fmt.Errorf("no canary named %s", term(ref, true))
}
