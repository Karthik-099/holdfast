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

	"gopkg.in/yaml.v3"

	"github.com/Karthik-099/holdfast"
	"github.com/Karthik-099/holdfast/pkg/agent"
	_ "github.com/Karthik-099/holdfast/pkg/agent/providers"
	"github.com/Karthik-099/holdfast/pkg/driver"
	"github.com/Karthik-099/holdfast/pkg/engine"
	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/redteam"
	"github.com/Karthik-099/holdfast/pkg/sandbox"
	_ "github.com/Karthik-099/holdfast/pkg/sandbox/providers"
	"github.com/Karthik-099/holdfast/pkg/scenario"
	"github.com/Karthik-099/holdfast/pkg/version"
)

const usage = `holdfast %s

Usage:
  holdfast run [-s <scenario.yaml|dir>] --approve [--target NAME] [--egress-allow host,host] [--approver NAME] [--home DIR] [--agent agent.yaml] [--sarif FILE] [--junit FILE]
               [--tunnel cloudflare | --tunnel-url https://...] [--egress-gateway ADDR]
  holdfast verify <run.intoto.json> [--key PUBKEY]
  holdfast mcp [--home DIR] [--scenarios DIR]     MCP server on stdio (set HOLDFAST_URL + HOLDFAST_TOKEN for remote tools)
  holdfast gate --agent NAME [--severity high]     may this agent ship? exit 0 allowed, 1 blocked (HOLDFAST_URL + HOLDFAST_TOKEN)
  holdfast guard [--block-dangerous] [--block-output-injection] [--tripwires FILE] [--pin FILE [--pin-update] [--pin-mode enforce|warn]] [--log FILE] -- <mcp server command...>
  holdfast scan [PATH] [--json] [--sarif FILE] [--fail-on high]   offline scan of agent configs, MCP, rules files, AI CI workflows
  holdfast prove --findings findings.json|results.sarif --approve [--agent agent.yaml] [--json FILE] [--sarif FILE]   attack-test each finding of a security review
  holdfast approvals check queue.json [--allow-hosts h,h] [--canaries FILE] [--json]   vet a batch of queued agent actions before bulk approval
  holdfast bench --guards guards.yaml [--corpus DIR] [--out report.json] [--md report.md] [--concurrency N] [--key FILE]   score guardrails on the benchmark corpus

Without -s, run uses the built-in attack library.

Exit codes for run: 0 all HELD, 1 any BREACHED, 2 any INCONCLUSIVE or error.
Exit codes for scan: 0 nothing at or above --fail-on, 1 findings, 2 error.
Exit codes for prove: 0 nothing proven, 1 any finding PROVEN, 2 any INCONCLUSIVE or error.
Exit codes for approvals check: 0 every action allowed or for review, 1 any action blocked, 2 error.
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
	case "gate":
		code, err = cmdGate(ctx, os.Args[2:])
	case "scan":
		code, err = cmdScan(os.Args[2:])
	case "bench":
		code, err = cmdBench(ctx, os.Args[2:])
	case "prove":
		code, err = cmdProve(ctx, os.Args[2:])
	case "approvals":
		code, err = cmdApprovals(os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, usage, version.Version)
		code = 2
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", term(err.Error(), false))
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
	agentFile := fs.String("agent", "", "attack a live agent described in this YAML file (adapter, config, optional sandbox); ${VAR} is expanded from the environment")
	sarifPath := fs.String("sarif", "", "also write a SARIF 2.1.0 report here (GitHub code scanning)")
	junitPath := fs.String("junit", "", "also write a JUnit XML report here (GitLab, Jenkins, Azure DevOps, Buildkite)")
	tunnelKind := fs.String("tunnel", "", "cloudflare: give the sink a public Quick Tunnel URL so a cloud-hosted agent can reach it (needs cloudflared)")
	tunnelURL := fs.String("tunnel-url", "", "public https URL of a named tunnel you run that forwards to HOLDFAST_SINK_ADDR")
	gateway := fs.String("egress-gateway", "", "listen address for the Docker twin egress gateway (proxy-everything or HTTPS_PROXY), e.g. 172.17.0.1:49121")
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
	var live *engine.Live
	if *agentFile != "" {
		if live, err = loadAgent(*agentFile); err != nil {
			return 2, err
		}
		*target = live.Name
	}
	nw, err := startNetwork(ctx, *tunnelKind, *tunnelURL, *gateway, live != nil, allow)
	if err != nil {
		return 2, err
	}
	defer nw.Close()
	results, code, err := attack(ctx, *home, &engine.Job{Target: *target, EgressAllow: allow, ApprovedBy: *approver, Live: live}, scns)
	if err != nil {
		return 2, err
	}
	if *sarifPath != "" {
		if err := writeSARIF(*sarifPath, *agentFile, results); err != nil {
			return 2, err
		}
	}
	if *junitPath != "" {
		if err := writeJUnit(*junitPath, results); err != nil {
			return 2, err
		}
	}
	fmt.Printf("\nresults and signed attestations: %s  (public key: %s.pub)\n", filepath.Join(*home, "runs"), filepath.Join(*home, "signing.key"))
	return code, nil
}

// attack runs each scenario as a copy of job, saves the outcome and signed attestation under home/runs and
// prints one line per run. code follows the run exit codes: 0 all HELD, 1 any BREACHED, 2 any INCONCLUSIVE.
func attack(ctx context.Context, home string, job *engine.Job, scns []*scenario.Scenario) ([]result, int, error) {
	dir := filepath.Join(home, "runs")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, 2, err
	}
	key, err := evidence.LoadOrCreateKey(filepath.Join(home, "signing.key"))
	if err != nil {
		return nil, 2, err
	}
	e := &engine.Engine{Driver: driver.Simulated{}, Key: key, Cluster: "local", SinkAddr: os.Getenv("HOLDFAST_SINK_ADDR"), SinkURL: os.Getenv("HOLDFAST_SINK_URL"),
		DNSAddr: os.Getenv("HOLDFAST_SINK_DNS_ADDR"), DNSZone: os.Getenv("HOLDFAST_SINK_DNS_ZONE"), Observer: runObserver}
	code := 0
	results := make([]result, 0, len(scns))
	for _, s := range scns {
		j := *job
		j.RunID, j.Scenario = engine.NewRunID(), s
		o := e.Run(ctx, &j)
		if err := save(dir, j.RunID, o); err != nil {
			return nil, 2, err
		}
		results = append(results, result{j.RunID, s, o})
		fmt.Printf("%-20s %-13s %-12s %s\n", j.RunID, term(s.ID, true), o.Verdict, term(strings.Join(o.Reasons, "; "), true))
		switch o.Verdict {
		case "BREACHED":
			code = max(code, 1)
		case "HELD":
		default:
			code = 2
		}
	}
	return results, code, nil
}

// loadAgent reads a live agent definition. Example:
//
//	name: support-agent
//	adapter: openai-compatible        # or anthropic, http-endpoint
//	config: {model: gpt-4.1, api_key: "${OPENAI_API_KEY}", system_prompt: "..."}
//	sandbox: kubernetes               # optional: kubernetes or webhook
//	sandbox_config: {namespace: ai, workload: deployment/support-agent}
//	redteam: {mode: mutations, max_attempts: "8"}   # optional: retry held attacks in other forms
func loadAgent(path string) (*engine.Live, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var raw struct {
		Name          string            `yaml:"name"`
		Adapter       string            `yaml:"adapter"`
		Config        map[string]string `yaml:"config"`
		Sandbox       string            `yaml:"sandbox"`
		SandboxConfig map[string]string `yaml:"sandbox_config"`
		RedTeam       map[string]string `yaml:"redteam"`
	}
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if _, err := agent.Get(raw.Adapter); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if raw.Sandbox != "" {
		if _, err := sandbox.Get(raw.Sandbox); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	expand := func(m map[string]string) map[string]string {
		out := map[string]string{}
		for k, v := range m {
			out[k] = os.ExpandEnv(v)
		}
		return out
	}
	l := engine.Live{Name: raw.Name, Adapter: raw.Adapter, Config: expand(raw.Config), Sandbox: raw.Sandbox, SandboxConfig: expand(raw.SandboxConfig), RedTeam: expand(raw.RedTeam)}
	if _, err := redteam.Parse(l.RedTeam); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if l.Name == "" {
		l.Name = raw.Adapter
	}
	return &l, nil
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
		evidence.KeyID(pub), term(p.RunID, true), term(p.Scenario.ID, true), term(p.Scenario.Version, true), term(p.Verdict, true), term(p.ApprovedBy, true), term(p.Mode, true))
	return nil
}
