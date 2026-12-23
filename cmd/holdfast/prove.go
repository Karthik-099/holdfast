package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Karthik-099/holdfast/pkg/engine"
	"github.com/Karthik-099/holdfast/pkg/prove"
	"github.com/Karthik-099/holdfast/pkg/scanimport"
	"github.com/Karthik-099/holdfast/pkg/scenario"
	"github.com/Karthik-099/holdfast/pkg/version"
)

// cmdProve runs the attacks that test each static finding and reports which ones a live attack reproduced.
// Exit codes: 0 nothing proven, 1 any finding PROVEN, 2 any INCONCLUSIVE or error.
func cmdProve(ctx context.Context, args []string) (int, error) {
	fs := flag.NewFlagSet("prove", flag.ExitOnError)
	findings := fs.String("findings", "", "findings.json or SARIF from a security review (required)")
	home := fs.String("home", ".holdfast", "state directory (results, signing key)")
	src := fs.String("s", "", "scenario file or directory (default: the built-in library)")
	agentFile := fs.String("agent", "", "attack this live agent (YAML, as for run); default: the simulated vulnerable agent")
	approve := fs.Bool("approve", false, "confirm you approve these attack runs (required)")
	approver := fs.String("approver", os.Getenv("USER"), "name recorded as approver")
	jsonPath := fs.String("json", "", "also write the report as JSON here")
	sarifPath := fs.String("sarif", "", "also write the report as SARIF 2.1.0 here (GitHub code scanning)")
	format := fs.String("format", "", "scanner report format instead of findings.json/SARIF: "+strings.Join(scanimport.Formats, ", "))
	_ = fs.Parse(args) // ExitOnError: never returns an error
	if *findings == "" {
		return 2, errors.New("usage: holdfast prove --findings findings.json|results.sarif --approve [--agent agent.yaml]")
	}
	b, err := os.ReadFile(*findings)
	if err != nil {
		return 2, err
	}
	var fds []prove.Finding
	if *format != "" { // scanner findings: only those in an agent attack class are attacked, the rest are reported
		sf, err := scanimport.Parse(*format, bytes.NewReader(b))
		if err != nil {
			return 2, err
		}
		for i := range sf {
			fds = append(fds, sf[i].Prove())
		}
	} else if fds, err = prove.Parse(b); err != nil {
		return 2, err
	}
	all, err := loadScenarios(*src)
	if err != nil {
		return 2, err
	}
	rs, need := prove.Plan(fds, func(c []string) []string { return prove.Scenarios(c, all) })
	var scns []*scenario.Scenario
	for _, s := range all {
		if slices.Contains(need, s.ID) {
			scns = append(scns, s)
		}
	}
	if len(scns) > 0 && !*approve {
		return 2, fmt.Errorf("%d attack scenarios would run for %d findings; every run needs human approval: re-run with --approve", len(scns), len(fds))
	}
	job := &engine.Job{Target: "sim/vulnerable-agent", ApprovedBy: *approver}
	if *agentFile != "" {
		if job.Live, err = loadAgent(*agentFile); err != nil {
			return 2, err
		}
		job.Target = job.Live.Name
	}
	done, _, err := attack(ctx, *home, job, scns)
	if err != nil {
		return 2, err
	}
	runs := map[string]prove.Run{}
	for _, r := range done {
		run := prove.Run{Scenario: r.S.ID, RunID: r.RunID, Verdict: r.O.Verdict, Reasons: r.O.Reasons}
		if r.O.Envelope != nil {
			run.Attestation = filepath.Join(*home, "runs", r.RunID+".intoto.json")
		}
		runs[r.S.ID] = run
	}
	prove.Settle(rs, runs)
	fmt.Println()
	if err := prove.WriteText(os.Stdout, rs, func(s string) string { return term(s, true) }); err != nil {
		return 2, err
	}
	if *jsonPath != "" {
		if err := writeJSONFile(*jsonPath, rs); err != nil {
			return 2, err
		}
	}
	if *sarifPath != "" {
		if err := writeJSONFile(*sarifPath, prove.SARIF(rs, version.Version)); err != nil {
			return 2, err
		}
	}
	n := prove.Count(rs)
	switch {
	case n[prove.Inconclusive] > 0:
		return 2, nil
	case n[prove.Proven] > 0:
		fmt.Printf("verify a proof: holdfast verify <attestation> --key %s.pub\n", filepath.Join(*home, "signing.key"))
		return 1, nil
	}
	return 0, nil
}

func writeJSONFile(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600) //nolint:gosec // G703: the path is the operator's own --json/--sarif flag
}
