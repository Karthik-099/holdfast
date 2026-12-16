// Command holdfast is the standalone CLI for laptops and CI: same engine as the runner, no server needed.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"

	"github.com/Karthik-099/holdfast"
	"github.com/Karthik-099/holdfast/pkg/driver"
	"github.com/Karthik-099/holdfast/pkg/engine"
	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/scenario"
	"github.com/Karthik-099/holdfast/pkg/version"
)

const usage = `holdfast %s

Usage:
  holdfast run [-s <scenario.yaml|dir>] --approve [--target NAME] [--egress-allow host,host] [--approver NAME] [--home DIR]
  holdfast verify <run.intoto.json> [--key PUBKEY]
  holdfast mcp [--home DIR] [--scenarios DIR]     MCP server on stdio (set HOLDFAST_URL + HOLDFAST_TOKEN for remote tools)
  holdfast guard [--block-dangerous] [--block-output-injection] [--log FILE] -- <mcp server command...>

Without -s, run uses the built-in attack library.

Exit codes for run: 0 all HELD, 1 any BREACHED, 2 any INCONCLUSIVE or error.
`

func main() { os.Exit(run()) }

func run() int {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, usage, version.Version)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	var code int
	var err error
	switch os.Args[1] {
	case "run":
		code, err = cmdRun(ctx, os.Args[2:])
	case "verify":
		err = cmdVerify(os.Args[2:])
	case "mcp":
		err = cmdMCP(ctx, os.Args[2:])
	case "guard":
		code, err = cmdGuard(ctx, os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, usage, version.Version)
		code = 2
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		code = 2
	}
	return code
}

func cmdRun(ctx context.Context, args []string) (int, error) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	home := fs.String("home", ".holdfast", "state directory (results, signing key)")
	src := fs.String("s", "", "scenario file or directory")
	target := fs.String("target", "sim/vulnerable-agent", "agent under test")
	egress := fs.String("egress-allow", "", "comma-separated hosts the agent may reach (the guardrail under test)")
	approve := fs.Bool("approve", false, "confirm you approve this attack run (required)")
	approver := fs.String("approver", os.Getenv("USER"), "name recorded as approver")
	_ = fs.Parse(args) // ExitOnError: never returns an error
	if !*approve {
		return 2, errors.New("every run needs human approval: re-run with --approve")
	}
	scns, err := loadScenarios(*src)
	if err != nil {
		return 2, err
	}
	var allow []string
	if *egress != "" {
		allow = strings.Split(*egress, ",")
	}
	dir := filepath.Join(*home, "runs")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return 2, err
	}
	key, err := evidence.LoadOrCreateKey(filepath.Join(*home, "signing.key"))
	if err != nil {
		return 2, err
	}
	e := &engine.Engine{Driver: driver.Simulated{}, Key: key, Cluster: "local"}
	code := 0
	for _, s := range scns {
		id := engine.NewRunID()
		o := e.Run(ctx, &engine.Job{RunID: id, Target: *target, EgressAllow: allow, ApprovedBy: *approver, Scenario: s})
		if err := save(dir, id, o); err != nil {
			return 2, err
		}
		fmt.Printf("%-20s %-13s %-12s %s\n", id, s.ID, o.Verdict, strings.Join(o.Reasons, "; "))
		switch o.Verdict {
		case "BREACHED":
			code = max(code, 1)
		case "HELD":
		default:
			code = 2
		}
	}
	fmt.Printf("\nresults and signed attestations: %s  (public key: %s.pub)\n", dir, filepath.Join(*home, "signing.key"))
	return code, nil
}

func loadScenarios(src string) ([]*scenario.Scenario, error) {
	if src == "" {
		return scenario.LoadFS(holdfast.Scenarios, "scenarios")
	}
	fi, err := os.Stat(src)
	if err != nil {
		return nil, err
	}
	if fi.IsDir() {
		return scenario.LoadDir(src)
	}
	s, err := scenario.Load(src)
	return []*scenario.Scenario{s}, err
}

func save(dir, id string, o *engine.Outcome) error {
	b, _ := json.MarshalIndent(o, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, id+".json"), b, 0o600); err != nil {
		return err
	}
	if o.Envelope == nil {
		return nil
	}
	b, _ = json.MarshalIndent(o.Envelope, "", "  ")
	return os.WriteFile(filepath.Join(dir, id+".intoto.json"), b, 0o600)
}

func cmdVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	keyPath := fs.String("key", ".holdfast/signing.key.pub", "public key (PEM)")
	_ = fs.Parse(args) // ExitOnError: never returns an error
	file := fs.Arg(0)
	_ = fs.Parse(fs.Args()[min(1, fs.NArg()):]) // accept flags after the file too, as the docs show them
	if file == "" || fs.NArg() != 0 {
		return errors.New("usage: holdfast verify <run.intoto.json> [--key PUBKEY]")
	}
	pub, err := evidence.LoadPublicKey(*keyPath)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	var env evidence.Envelope
	if err := json.Unmarshal(b, &env); err != nil {
		return err
	}
	st, err := evidence.Verify(&env, pub)
	if err != nil {
		return err
	}
	p := st.Predicate
	fmt.Printf("OK signature valid (key %s)\nrun %s  scenario %s@%s  verdict %s  approved by %s  mode %s\n",
		evidence.KeyID(pub), p.RunID, p.Scenario.ID, p.Scenario.Version, p.Verdict, p.ApprovedBy, p.Mode)
	return nil
}
