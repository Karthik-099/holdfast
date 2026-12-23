package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Karthik-099/holdfast/pkg/engine"
	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/ocsf"
	"github.com/Karthik-099/holdfast/pkg/scenario"
	"github.com/Karthik-099/holdfast/pkg/sigma"
	"github.com/Karthik-099/holdfast/pkg/version"
)

const exportUsage = "usage: holdfast export ocsf|sigma [--home .holdfast] [-s scenarios] [-o FILE] | holdfast export paths [--server URL] [-o FILE]"

// cmdExport writes local results (holdfast run's --home) as OCSF findings or Sigma rules, or fetches the proven
// agent attack paths (holdfast.agent-path/v1) from the control plane.
func cmdExport(ctx context.Context, args []string) (int, error) {
	if len(args) == 0 || !slices.Contains([]string{"ocsf", "sigma", "paths"}, args[0]) {
		return 2, errors.New(exportUsage)
	}
	fs := flag.NewFlagSet("export "+args[0], flag.ContinueOnError)
	home := fs.String("home", ".holdfast", "state directory of holdfast run (results)")
	src := fs.String("s", "", "scenario file or directory the runs used (default: the built-in library)")
	server := fs.String("server", os.Getenv("HOLDFAST_URL"), "control plane URL (HOLDFAST_URL), for paths")
	out := fs.String("o", "-", "output file, - for stdout")
	if err := fs.Parse(args[1:]); err != nil {
		return 2, err
	}
	var b []byte
	switch args[0] {
	case "paths":
		if err := remote(ctx, *server, "GET", "/api/v1/export/agent-paths", nil, &b); err != nil {
			return 2, err
		}
	default:
		runs, err := localRuns(filepath.Join(*home, "runs"), *src)
		if err != nil {
			return 2, err
		}
		if b, err = exportLocal(args[0], runs); err != nil {
			return 2, err
		}
	}
	if *out == "-" {
		_, err := os.Stdout.Write(b)
		return 0, err
	}
	if err := os.WriteFile(*out, b, 0o600); err != nil { //nolint:gosec // G703: the operator's own -o flag
		return 2, err
	}
	fmt.Fprintln(os.Stderr, "wrote", *out)
	return 0, nil
}

// localRun is one saved outcome with the run statement it carries and its scenario (nil when not in the library).
type localRun struct {
	O  engine.Outcome
	St evidence.Statement
	S  *scenario.Scenario
}

// localRuns reads home/runs/<id>.json, oldest first. The statements are read, not verified: verify them
// with `holdfast verify`.
func localRuns(dir, src string) ([]localRun, error) {
	scns, err := loadScenarios(src)
	if err != nil {
		return nil, err
	}
	byID := map[string]*scenario.Scenario{}
	for _, s := range scns {
		byID[s.ID] = s
	}
	paths, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	slices.Sort(paths)
	var out []localRun
	for _, p := range paths {
		if strings.HasSuffix(p, ".intoto.json") {
			continue
		}
		b, err := os.ReadFile(p) //nolint:gosec // G304: the operator's own results directory
		if err != nil {
			return nil, err
		}
		var r localRun
		if err := json.Unmarshal(b, &r.O); err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		if r.O.Envelope != nil {
			if body, err := base64.StdEncoding.DecodeString(r.O.Envelope.Payload); err == nil {
				_ = json.Unmarshal(body, &r.St)
			}
		}
		if r.St.Predicate.RunID == "" {
			r.St.Predicate.RunID = strings.TrimSuffix(filepath.Base(p), ".json")
		}
		r.S = byID[r.St.Predicate.Scenario.ID]
		out = append(out, r)
	}
	slices.SortStableFunc(out, func(a, b localRun) int { return a.O.Finished.Compare(b.O.Finished) })
	if len(out) == 0 {
		return nil, fmt.Errorf("no results in %s: run `holdfast run` first, or pass --home", dir)
	}
	return out, nil
}

func exportLocal(format string, runs []localRun) ([]byte, error) {
	var b strings.Builder
	if format == "ocsf" {
		enc := json.NewEncoder(&b)
		for i := range runs {
			r := &runs[i]
			p := &r.St.Predicate
			in := ocsf.Input{UID: p.RunID, RunID: p.RunID, ScenarioID: p.Scenario.ID, Verdict: r.O.Verdict, Strength: r.O.Strength, Mode: p.Mode,
				Reasons: r.O.Reasons, Time: r.O.Finished, Start: r.O.Started, End: r.O.Finished}
			if len(r.St.Subject) > 0 {
				in.Subject = r.St.Subject[0].Name
			}
			if r.S != nil {
				in.ScenarioName, in.Severity, in.OWASPLLM, in.ATLAS = r.S.Name, r.S.Severity, r.S.MapsTo.OWASPLLM, r.S.MapsTo.MITREAtlas
			}
			if err := enc.Encode(ocsf.Map(&in, version.Version)); err != nil {
				return nil, err
			}
		}
		return []byte(b.String()), nil
	}
	// sigma: the latest BREACHED run of each scenario
	latest := map[string]*localRun{}
	var order []string
	for i := range runs {
		r := &runs[i]
		if r.O.Verdict != "BREACHED" || r.S == nil {
			continue
		}
		if _, seen := latest[r.S.ID]; !seen {
			order = append(order, r.S.ID)
		}
		latest[r.S.ID] = r
	}
	slices.Sort(order)
	var rules []sigma.Rule
	for _, id := range order {
		r := latest[id]
		rules = append(rules, sigma.Generate(r.S, r.St.Predicate.RunID, r.O.Finished, r.O.Events)...)
	}
	if len(rules) == 0 {
		return nil, errors.New("no BREACHED run of a known scenario with an indicator a Sigma rule can match")
	}
	return sigma.Marshal(rules)
}
