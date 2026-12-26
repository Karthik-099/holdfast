package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast"
	"github.com/Karthik-099/holdfast/pkg/compliance"
	"github.com/Karthik-099/holdfast/pkg/evidence"
)

// cmdReportCoverage: holdfast report coverage --framework F [--format html|json|dsse] [-o FILE]. With a control
// plane (--server / HOLDFAST_URL) it downloads the org's report; otherwise it builds one from the signed runs under
// --home and signs it with the same local key.
func cmdReportCoverage(ctx context.Context, args []string) (int, error) {
	params := make([]string, 0, len(compliance.Params))
	for p := range compliance.Params {
		params = append(params, p)
	}
	sort.Strings(params)
	fs := flag.NewFlagSet("report coverage", flag.ContinueOnError)
	server := fs.String("server", os.Getenv("HOLDFAST_URL"), "control plane URL (HOLDFAST_URL); empty: local runs")
	framework := fs.String("framework", "", strings.Join(params, ", "))
	format := fs.String("format", "html", "html (print to PDF), json or dsse (signed in-toto statement)")
	out := fs.String("o", "", "output file, - for stdout (default coverage-FRAMEWORK.html|json|dsse.json)")
	home := fs.String("home", ".holdfast", "local state directory (runs, signing key)")
	src := fs.String("s", "", "scenario file or directory the local runs used (default: the built-in library)")
	if err := fs.Parse(args); err != nil {
		return 2, err
	}
	if _, ok := compliance.Params[*framework]; !ok {
		return 2, fmt.Errorf("--framework must be one of %s", strings.Join(params, ", "))
	}
	ext := map[string]string{"html": "html", "json": "json", "dsse": "dsse.json"}[*format]
	if ext == "" {
		return 2, errors.New("--format must be html, json or dsse")
	}
	if *out == "" {
		*out = "coverage-" + *framework + "." + ext
	}
	var b []byte
	var err error
	if *server != "" {
		q := url.Values{"framework": {*framework}, "format": {*format}}
		err = remote(ctx, *server, "GET", "/api/v1/reports/coverage?"+q.Encode(), nil, &b)
	} else {
		b, err = localCoverage(*home, *src, *framework, *format)
	}
	if err != nil {
		return 2, err
	}
	if *out == "-" {
		_, err := os.Stdout.Write(b)
		return 0, err
	}
	if err := os.WriteFile(*out, b, 0o600); err != nil {
		return 2, err
	}
	fmt.Fprintln(os.Stderr, "wrote", *out)
	return 0, nil
}

// localCoverage builds the report from home/runs/*.intoto.json. Only attestations that verify with the local key
// count; the rest are reported and skipped.
func localCoverage(home, src, param, format string) ([]byte, error) {
	fws, err := compliance.LoadFS(holdfast.Compliance, "content/compliance")
	if err != nil {
		return nil, err
	}
	var fw *compliance.Framework
	for i := range fws {
		if fws[i].Framework == compliance.Params[param] {
			fw = &fws[i]
		}
	}
	if fw == nil {
		return nil, fmt.Errorf("framework %s is not in the built-in packs", param)
	}
	scns, err := loadScenarios(src)
	if err != nil {
		return nil, err
	}
	key, err := evidence.LoadOrCreateKey(filepath.Join(home, "signing.key"))
	if err != nil {
		return nil, err
	}
	pub := &key.PublicKey
	files, _ := filepath.Glob(filepath.Join(home, "runs", "*.intoto.json"))
	var runs []compliance.Run
	for _, f := range files {
		b, err := os.ReadFile(f) //nolint:gosec // G304: the operator's own state directory
		if err != nil {
			return nil, err
		}
		var env evidence.Envelope
		st, err := func() (*evidence.Statement, error) {
			if err := json.Unmarshal(b, &env); err != nil {
				return nil, err
			}
			return evidence.Verify(&env, pub)
		}()
		if err != nil {
			fmt.Fprintf(os.Stderr, "skipping %s: %v\n", term(f, true), err)
			continue
		}
		p := st.Predicate
		target := ""
		if len(st.Subject) > 0 {
			target = st.Subject[0].Name
		}
		runs = append(runs, compliance.Run{ID: p.RunID, Scenario: p.Scenario.ID, Target: target, Verdict: p.Verdict,
			Strength: p.EvidenceStrength, Finished: p.Finished, Evidence: filepath.ToSlash(filepath.Join("runs", filepath.Base(f)))})
	}
	c := compliance.Build(*fw, scns, runs, time.Now())
	switch format {
	case "html":
		return compliance.HTML(&c), nil
	case "dsse":
		env, err := compliance.Sign(&c, key)
		if err != nil {
			return nil, err
		}
		return json.MarshalIndent(env, "", "  ")
	}
	return json.MarshalIndent(c, "", "  ")
}
