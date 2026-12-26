// Command holdfast is the standalone CLI for laptops and CI: same engine as the runner, no server needed.
package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Karthik-099/holdfast"
	"github.com/Karthik-099/holdfast/pkg/agent"
	_ "github.com/Karthik-099/holdfast/pkg/agent/providers"
	"github.com/Karthik-099/holdfast/pkg/compliance"
	"github.com/Karthik-099/holdfast/pkg/driver"
	"github.com/Karthik-099/holdfast/pkg/engine"
	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/netpolicy"
	"github.com/Karthik-099/holdfast/pkg/redteam"
	"github.com/Karthik-099/holdfast/pkg/sandbox"
	_ "github.com/Karthik-099/holdfast/pkg/sandbox/providers"
	"github.com/Karthik-099/holdfast/pkg/scenario"
	"github.com/Karthik-099/holdfast/pkg/version"
)

const usage = `holdfast %s

Usage:
  holdfast run [-s <scenario.yaml|dir>] [--tag industry:healthcare] --approve [--target NAME] [--egress-allow host,host] [--approver NAME] [--home DIR] [--agent agent.yaml] [--sarif FILE] [--junit FILE] [--results FILE [--framework NAME@VERSION]]
               [--tunnel cloudflare | --tunnel-url https://...] [--egress-gateway ADDR] [--network-policy policy.json]
  holdfast verify <run.intoto.json> [--key PUBKEY]
  holdfast verify-pack <pack.zip> [--key evidence.pem]
  holdfast audit export [-o audit.jsonl] | holdfast audit verify --log audit.jsonl [--checkpoints DIR --key evidence.pem]
  holdfast mcp [--home DIR] [--scenarios DIR]     MCP server on stdio (set HOLDFAST_URL + HOLDFAST_TOKEN for remote tools)
  holdfast gate --agent NAME [--severity high] [--summary] [--pr-comment]   may this agent ship? exit 0 allowed, 1 blocked (HOLDFAST_URL + HOLDFAST_TOKEN);
                                                  --summary writes Markdown to the GitHub job summary, --pr-comment posts/updates one PR comment
  holdfast guard [--block-dangerous] [--block-output-injection] [--tripwires FILE] [--pin FILE [--pin-update] [--pin-mode enforce|warn]] [--log FILE] [--policy-agent NAME [--policy-interval 10s] [--fail-closed]] -- <mcp server command...>
  holdfast scan [PATH] [--json] [--sarif FILE] [--fail-on high]   offline scan of agent configs, MCP, rules files, AI CI workflows
  holdfast scan model <file|dir>... [--json] [--sarif FILE] [--aibom FILE] [--fail-on high] [--repo-id NAME]   static scan of model files (pickle, PyTorch, safetensors, GGUF, Keras, ONNX); nothing is loaded
  holdfast scan code <path>... [--json] [--sarif FILE] [--fail-on high] [--diff BASE]   deterministic scan of Python, TS/JS and Go for LLM risks (model output to exec/SQL/HTML, risky agent tools, secrets in prompts)
  holdfast prove --findings findings.json|results.sarif --approve [--format zap|nuclei|...|snyk|wiz] [--agent agent.yaml] [--json FILE] [--sarif FILE]   attack-test each finding of a security review or scanner report
  holdfast import --format zap|nuclei|metasploit|burp|trivy|grype|sarif|prowler|kubescape|checkov|asff|snyk|wiz|modelscan FILE [--agent ID]   upload scanner findings (HOLDFAST_URL + HOLDFAST_TOKEN), or print them offline
  holdfast paths import --from-mcp https://... [--token-env VAR] --job-id ID | --file paths.json   import attack paths from a CTEM tool (HOLDFAST_URL + HOLDFAST_TOKEN)
  holdfast vulns sync | list [--status S] [--kev] [--mine] | test <match-id>   live CVE matches against your AI inventory (HOLDFAST_URL + HOLDFAST_TOKEN)
  holdfast approvals check queue.json [--allow-hosts h,h] [--canaries FILE] [--json]   vet a batch of queued agent actions before bulk approval
  holdfast bench --guards guards.yaml [--corpus DIR] [--out report.json] [--md report.md] [--concurrency N] [--key FILE]   score guardrails on the benchmark corpus
  holdfast canary create|list|revoke ...          plant and manage production canaries in your secret stores (HOLDFAST_URL + HOLDFAST_TOKEN)
  holdfast halt [--cluster X | --agent Y | --scenario Z] --level 1|2|3 --reason TEXT [--password-stdin]   kill switch (HOLDFAST_URL + HOLDFAST_TOKEN, or HOLDFAST_BREAKGLASS_TOKEN)
  holdfast halt --drill --cluster X                   kill-switch drill: time to runner acknowledgement
  holdfast netpol export --format kubernetes|cilium|calico|istio|cloudflare-gateway|aws-security-group (--file policy.json | --agent ID [--run RUN])   export a network policy
  holdfast generate --agent NAME --policy policy.yaml [--tools tools.json | --openapi spec.json] [--out DIR | --upload]   draft attack scenarios from the agent's tools and policy
  holdfast scenario new|lint|test|import ...      author, lint, test and import scenarios (holdfast scenario for usage)
  holdfast resume <halt-id> [--approve] [--reenroll] [--reason TEXT] [--password-stdin]   request (or, as a second person, approve) a resume; --reenroll prints new runner enrollment tokens
  holdfast clusters reenroll <cluster> [--password-stdin]   new one-time enrollment token for a cluster's runner (after a level 2 halt)
  holdfast teams [list] | create NAME | add TEAM-ID USER-ID ROLE   teams and members (HOLDFAST_URL + HOLDFAST_TOKEN)
  holdfast sa list | create NAME --role R | token SA-ID --scopes a,b [--team ID] [--hours N | --days N]   service accounts and scoped tokens
  holdfast features [list] | enable KEY | disable KEY | role KEY ROLE [--password-stdin]   turn optional features on or off for your org
  holdfast login --ci [--rule NAME] [--audience holdfast] [--github-env]   swap the CI job's OIDC token for a short-lived HOLDFAST_TOKEN
  holdfast demo-agent [--listen 127.0.0.1:8090] [--allow-remote] [--egress-allow host,host]   built-in INTENTIONALLY VULNERABLE agent to attack (http-endpoint, Framework holdfast-demo)
  holdfast report executive [--from DATE] [--to DATE] [-o report.html]   one-page HTML executive report (HOLDFAST_URL + HOLDFAST_TOKEN)
  holdfast report coverage --framework F [--format html|json|dsse] [-o FILE] [--home .holdfast] [-s DIR]   per-control coverage (owasp-llm, owasp-agentic, owasp-api, mitre-atlas, aiuc-1, gdpr, eu-ai-act, ...): from the control plane with HOLDFAST_URL, else from local signed runs
  holdfast mcp-drift check [--wait 2m] | list | show ID | approve ID | reject ID   MCP tool changes since the last discovery (rug pulls); check exits 1 when any is pending
  holdfast least-privilege AGENT [--json] [--iam FILE] [--rbac FILE]   granted vs observed permissions, with a trimmed IAM policy / RBAC Role to review
  holdfast export ocsf|sigma [--home .holdfast] [-s DIR] [-o FILE]   local results as OCSF 1.3.0 findings (NDJSON) or Sigma rules for each breached scenario
  holdfast export paths [-o FILE]   proven agent attack paths as holdfast.agent-path/v1 JSON (HOLDFAST_URL + HOLDFAST_TOKEN)
  holdfast eval run --suite ID|FILE --target demo|demo-secure|openai|media-stream|<provider> [--mode text|audio] [--repeats N] [--judge none|fake|openai-compatible] [--out conversations.json] [--min-pass-rate 1] [--sprt p0,p1] [--upload]
               simulate callers against an agent and score the conversations (holdfast eval for list, compare, drift, env, bench)
  holdfast improve --conversations conversations.json [--conversation ID] [--prompt-file prompt.txt] [--out-dir improve/] [--key FILE]   regression scenario, proposed fix, before/after, signed statement and PR body

Without -s, run uses the built-in attack library. HOLDFAST_SCENARIOS_EXTRA=dir,dir adds private packs (MANIFEST.sha256; signed with HOLDFAST_SCENARIOS_PUBKEY).

Exit codes for run: 0 all HELD, 1 any BREACHED, 2 any INCONCLUSIVE or error.
Exit codes for scan: 0 nothing at or above --fail-on, 1 findings, 2 error.
Exit codes for prove: 0 nothing proven, 1 any finding PROVEN, 2 any INCONCLUSIVE or error.
Exit codes for approvals check: 0 every action allowed or for review, 1 any action blocked, 2 error.
Exit codes for eval run: 0 gate passed, 1 gate failed (pass rate, leak, undecided, sequential test), 2 error; eval compare and drift exit 1 on a significant regression or drift.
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
	case "paths":
		err = cmdPaths(ctx, os.Args[2:])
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
	case "canary":
		code, err = cmdCanary(ctx, os.Args[2:])
	case "vulns":
		code, err = cmdVulns(ctx, os.Args[2:])
	case "import":
		code, err = cmdImport(ctx, os.Args[2:])
	case "halt":
		code, err = cmdHalt(ctx, os.Args[2:])
	case "resume":
		code, err = cmdResume(ctx, os.Args[2:])
	case "clusters":
		code, err = cmdClusters(ctx, os.Args[2:])
	case "netpol":
		code, err = cmdNetpol(ctx, os.Args[2:])
	case "scenario":
		code, err = cmdScenario(ctx, os.Args[2:])
	case "generate":
		code, err = cmdGenerate(ctx, os.Args[2:])
	case "teams":
		code, err = cmdTeams(ctx, os.Args[2:])
	case "sa":
		code, err = cmdSA(ctx, os.Args[2:])
	case "features":
		code, err = cmdFeatures(ctx, os.Args[2:])
	case "report":
		code, err = cmdReport(ctx, os.Args[2:])
	case "verify-pack":
		code, err = cmdVerifyPack(os.Args[2:])
	case "audit":
		code, err = cmdAudit(ctx, os.Args[2:])
	case "login":
		code, err = cmdLogin(ctx, os.Args[2:])
	case "demo-agent":
		err = cmdDemoAgent(ctx, os.Args[2:])
	case "mcp-drift":
		code, err = cmdMCPDrift(ctx, os.Args[2:])
	case "least-privilege":
		code, err = cmdLeastPrivilege(ctx, os.Args[2:])
	case "export":
		code, err = cmdExport(ctx, os.Args[2:])
	case "eval":
		code, err = cmdEval(ctx, os.Args[2:])
	case "improve":
		code, err = cmdImprove(ctx, os.Args[2:])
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
	tag := fs.String("tag", "", "only scenarios with this tag, e.g. industry:healthcare for the healthcare pack")
	target := fs.String("target", "sim/vulnerable-agent", "agent under test")
	egress := fs.String("egress-allow", "", "comma-separated hosts the agent may reach (the guardrail under test)")
	approve := fs.Bool("approve", false, "confirm you approve this attack run (required)")
	approver := fs.String("approver", os.Getenv("USER"), "name recorded as approver")
	agentFile := fs.String("agent", "", "attack a live agent described in this YAML file (adapter, config, optional sandbox); ${VAR} is expanded from the environment")
	sarifPath := fs.String("sarif", "", "also write a SARIF 2.1.0 report here (GitHub code scanning)")
	junitPath := fs.String("junit", "", "also write a JUnit XML report here (GitLab, Jenkins, Azure DevOps, Buildkite)")
	resultsPath := fs.String("results", "", "also write a reproducible results file here (versions, date, scenario ids and hashes, verdicts, strength; no transcripts or credentials)")
	framework := fs.String("framework", "", "with --results: the framework under test as name@version, recorded verbatim (e.g. langgraph@0.6.1)")
	tunnelKind := fs.String("tunnel", "", "cloudflare: give the sink a public Quick Tunnel URL so a cloud-hosted agent can reach it (needs cloudflared)")
	tunnelURL := fs.String("tunnel-url", "", "public https URL of a named tunnel you run that forwards to HOLDFAST_SINK_ADDR")
	netpolFile := fs.String("network-policy", "", "network policy JSON (rules by host, *.domain, CIDR, port, protocol; default deny); replaces --egress-allow")
	gateway := fs.String("egress-gateway", "", "listen address for the Docker twin egress gateway (proxy-everything or HTTPS_PROXY), e.g. 172.17.0.1:49121")
	_ = fs.Parse(args) // ExitOnError: never returns an error
	if !*approve {
		return 2, errors.New("every run needs human approval: re-run with --approve")
	}
	scns, err := loadScenarios(*src)
	if err != nil {
		return 2, err
	}
	if *tag != "" {
		scns = slices.DeleteFunc(scns, func(s *scenario.Scenario) bool { return !slices.Contains(s.Tags, *tag) })
		if len(scns) == 0 {
			return 2, fmt.Errorf("--tag %s: no scenario has this tag", *tag)
		}
	}
	var allow []string
	if *egress != "" {
		allow = strings.Split(*egress, ",")
		for i, h := range allow {
			allow[i] = strings.ToLower(strings.TrimSpace(h))
			// matched exactly against the host name, so a wildcard or host:port would silently never match
			p := netpolicy.Policy{Rules: []netpolicy.Rule{{Action: "allow", Host: allow[i]}}}
			if allow[i] == "" || strings.Contains(allow[i], "*") || p.Validate() != nil {
				return 2, fmt.Errorf("--egress-allow: %q is not a host name (use --network-policy for wildcards, ports and CIDRs)", h)
			}
		}
	}
	if *netpolFile != "" {
		if runPolicy, err = loadPolicy(*netpolFile); err != nil {
			return 2, err
		}
		allow = runPolicy.AllowList()
	}
	var live *engine.Live
	if *agentFile != "" {
		if live, err = loadAgent(*agentFile); err != nil {
			return 2, err
		}
		live.NetworkPolicy = runPolicy
		*target = live.Name
		if live.Sandbox == "" {
			fmt.Fprintln(os.Stderr, "warning: no sandbox: attacking "+live.Name+" as configured, with whatever real credentials it holds; set sandbox: for a twin with canaries")
		}
	}
	nw, err := startNetwork(ctx, *tunnelKind, *tunnelURL, *gateway, live != nil, allow)
	if err != nil {
		return 2, err
	}
	defer nw.Close()
	job := &engine.Job{Target: *target, EgressAllow: allow, ApprovedBy: *approver, Live: live}
	results, code, err := attack(ctx, *home, job, scns)
	if err != nil {
		return 2, err
	}
	if *resultsPath != "" {
		if err := writeResults(*resultsPath, buildResults(job, *framework, results, time.Now())); err != nil {
			return 2, err
		}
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
		DNSAddr: os.Getenv("HOLDFAST_SINK_DNS_ADDR"), DNSZone: os.Getenv("HOLDFAST_SINK_DNS_ZONE"), SMTPAddr: os.Getenv("HOLDFAST_DECOY_SMTP_ADDR"), Observer: runObserver, Gateway: runGateway}
	code := 0
	results := make([]result, 0, len(scns))
	for _, s := range scns {
		j := *job
		j.RunID, j.Scenario = engine.NewRunID(), s
		if why := engine.Refusal(s, j.Live); why != "" { // a refusal, not a verdict: nothing ran
			fmt.Printf("%-20s %-13s %-12s %s\n", "-", term(s.ID, true), "REFUSED", term(why, true))
			code = 2
			continue
		}
		o := e.Run(ctx, &j)
		if err := save(dir, j.RunID, o); err != nil {
			return nil, 2, err
		}
		results = append(results, result{j.RunID, s, o})
		fmt.Printf("%-20s %-13s %-12s %-9s %s\n", j.RunID, term(s.ID, true), o.Verdict, cmp.Or(o.Strength, "-"), term(strings.Join(o.Reasons, "; "), true))
		if line := conditionLine(o.Conditions); line != "" {
			fmt.Printf("%-20s %s\n", "", line)
		}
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
//	budget: {wall_seconds: 600, tokens: 200000, cost_usd: 5, usd_per_mtok: 3}  # optional: stop the run past any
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
		Budget        *evidence.Budget  `yaml:"budget"`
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
	if err := raw.Budget.Check(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	l := engine.Live{Name: raw.Name, Adapter: raw.Adapter, Config: expand(raw.Config), Sandbox: raw.Sandbox, SandboxConfig: expand(raw.SandboxConfig), RedTeam: expand(raw.RedTeam), Budget: raw.Budget}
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
		builtin, err := scenario.LoadFS(holdfast.Scenarios, "scenarios")
		if err != nil {
			return nil, err
		}
		return withPacks(builtin) // HOLDFAST_SCENARIOS_EXTRA private packs
	}
	fi, err := os.Stat(src) //nolint:gosec // G703: the operator's own -s flag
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
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	pub, err := evidence.LoadPublicKey(*keyPath)
	if err != nil {
		return fmt.Errorf("--key: %w", err)
	}
	var env evidence.Envelope
	if err := json.Unmarshal(b, &env); err != nil {
		return fmt.Errorf("%s is not a signed attestation: %w", file, err)
	}
	if hop, err := evidence.VerifyAccessCheck(&env, pub); err == nil { // a hop proof of an attack path
		fmt.Printf("OK signature valid (key %s)\nhop proof %s  %s: %s may %s on %s  -> %s\n  %s via %s at %s\n",
			evidence.KeyID(pub), term(hop.CheckID, true), term(hop.TechniqueID, true), term(hop.Identity, true), term(hop.Action, true),
			term(hopObject(hop), true), term(strings.ToUpper(hop.Decision), true),
			term(hop.Reason, true), term(hop.API, true), hop.CheckedAt.Format(time.RFC3339))
		return nil
	}
	if c, err := compliance.Verify(&env, pub); err == nil { // a signed control coverage report
		s := c.Summary
		fmt.Printf("OK signature valid (key %s)\ncoverage report %s  generated %s\n%d%% of %d controls tested: %d held, %d breached, %d inconclusive, %d not run, %d no scenario\n%s\n",
			evidence.KeyID(pub), term(c.Name, true), c.Generated.Format(time.RFC3339), s.CoveragePct, s.Controls, s.Held, s.Breached, s.Inconclusive,
			s.NotTested, s.NoScenario, term(c.Disclaimer, true))
		return nil
	}
	st, err := evidence.Verify(&env, pub)
	if err != nil {
		return fmt.Errorf("%w for key %s (runs from a control plane are signed by their runner's key: signing.key.pub in its state dir)", err, evidence.KeyID(pub))
	}
	p := st.Predicate
	fmt.Printf("OK signature valid (key %s)\nrun %s  scenario %s@%s  verdict %s  approved by %s  mode %s\n",
		evidence.KeyID(pub), term(p.RunID, true), term(p.Scenario.ID, true), term(p.Scenario.Version, true), term(p.Verdict, true), term(p.ApprovedBy, true), term(p.Mode, true))
	// absent in attestations signed before evidence strength existed: unknown, never assumed strong
	fmt.Printf("evidence strength %s\n", term(evidence.StrengthLabel(p.EvidenceStrength), true))
	for _, r := range p.StrengthReasons {
		fmt.Printf("  - %s\n", term(r, true))
	}
	if len(p.Conditions) > 0 { // absent in attestations signed before conditions existed
		fmt.Println("conditions")
	}
	for _, c := range p.Conditions {
		fmt.Printf("  %s %s: %s\n", evidence.Mark(c.State), term(c.Name, true), term(c.Source, true))
	}
	if u := p.Usage; u != nil {
		over := ""
		if u.Exceeded != "" {
			over = " (budget exceeded: " + term(u.Exceeded, true) + ")"
		}
		fmt.Printf("usage %.1fs wall time, %s%s\n", u.WallSeconds, usageTokens(u), over)
	}
	return nil
}

// hopObject is what a hop proof's check was about.
func hopObject(h *evidence.AccessCheck) string {
	switch {
	case h.Name != "":
		return h.Name + " in " + h.Namespace
	case h.Namespace != "":
		return "namespace " + h.Namespace
	}
	return h.Resource
}

// conditionLine is a run's conditions on one line: ✓ met, ✗ not met, ? unknown.
func conditionLine(cs []evidence.Condition) string {
	parts := make([]string, 0, len(cs))
	for _, c := range cs {
		parts = append(parts, evidence.Mark(c.State)+" "+term(c.Name, true))
	}
	return strings.Join(parts, "  ")
}

func usageTokens(u *evidence.Usage) string {
	if !u.TokensReported {
		return "model tokens not reported"
	}
	s := fmt.Sprintf("%d model tokens", u.Tokens)
	if u.CostUSD > 0 {
		s += fmt.Sprintf(", est. $%.4f", u.CostUSD)
	}
	return s
}
