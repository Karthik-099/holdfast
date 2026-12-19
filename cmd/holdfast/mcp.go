package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast"
	"github.com/Karthik-099/holdfast/internal/guard"
	"github.com/Karthik-099/holdfast/internal/mcpserver"
	"github.com/Karthik-099/holdfast/pkg/approvals"
	"github.com/Karthik-099/holdfast/pkg/integration"
)

func rules(path string) (*integration.Rules, error) {
	if path != "" {
		return integration.LoadRules(path)
	}
	return integration.ParseRules(holdfast.Rules)
}

func cmdMCP(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("mcp", flag.ExitOnError)
	home := fs.String("home", ".holdfast", "state directory (results, signing key)")
	dir := fs.String("scenarios", "", "scenario directory (default: built-in library)")
	rulesPath := fs.String("rules", "", "discovery rules file (default: built-in)")
	_ = fs.Parse(args)
	scns, err := loadScenarios(*dir)
	if err != nil {
		return err
	}
	r, err := rules(*rulesPath)
	if err != nil {
		return err
	}
	s := &mcpserver.Server{Scenarios: scns, Rules: r, Home: *home, Remote: os.Getenv("HOLDFAST_URL"), Token: os.Getenv("HOLDFAST_TOKEN")}
	return s.Serve(ctx, os.Stdin, os.Stdout) // stdout is the protocol channel: logs go to stderr only
}

func cmdGuard(ctx context.Context, args []string) (int, error) {
	fs := flag.NewFlagSet("guard", flag.ExitOnError)
	dangerous := fs.Bool("block-dangerous", false, "also hide high-agency tools (shell, exec, file write, ...)")
	output := fs.Bool("block-output-injection", false, "withhold tool results that contain instructions aimed at the agent")
	logPath := fs.String("log", "", "append audit events (JSON lines) to this file; default stderr")
	rulesPath := fs.String("rules", "", "poisoning rules file (default: built-in)")
	tripwires := fs.String("tripwires", "", "file of tripwire decoy values, one per line (from Holdfast → Tripwires); calls carrying one are blocked")
	pinPath := fs.String("pin", "", "tool pin file (JSON): pins each tool's definition hash on first run, then hides and refuses changed or new tools")
	pinUpdate := fs.Bool("pin-update", false, "re-pin the tool definitions the server lists this session (after reviewing the change)")
	pinMode := fs.String("pin-mode", "enforce", "enforce: hide changed/new tools; warn: only log tool.changed / tool.added")
	policyAgent := fs.String("policy-agent", "", "poll the control plane's kill switch for this agent (HOLDFAST_URL + HOLDFAST_TOKEN): deny every tool call while it is halted at level 3 or contained")
	policyEvery := fs.Duration("policy-interval", 10*time.Second, "kill-switch poll interval")
	failClosed := fs.Bool("fail-closed", false, "with --policy-agent: deny every tool call while the control plane cannot be reached")
	blockSecrets := fs.Bool("block-secrets", false, "refuse tool calls whose arguments carry a credential and withhold tool output that carries one")
	var allowHosts multiFlag
	fs.Var(&allowHosts, "allow-host", "run every tool call through the approval firewall; hosts (and subdomains) calls may send data to (repeatable)")
	// remote MCP gateway
	remote := fs.String("remote", "", "guard a remote MCP server at this URL (Streamable HTTP) instead of a local command")
	legacy := fs.Bool("legacy-sse", false, "with --remote: the server speaks the 2024-11-05 HTTP+SSE transport (the URL is its SSE endpoint)")
	listen := fs.String("listen", "127.0.0.1:8787", "with --remote: address the gateway listens on")
	upstreamAuthEnv := fs.String("upstream-auth-env", "", "with --remote: environment variable holding the gateway's own credential for the upstream (sent as Authorization: Bearer)")
	passthrough := fs.Bool("passthrough-auth", false, "with --remote: forward the client's Authorization header upstream (token passthrough; an MCP anti-pattern, avoid)")
	tokenEnv := fs.String("token-env", "", "with --remote: environment variable holding the bearer token clients must present to the gateway")
	var origins multiFlag
	fs.Var(&origins, "allow-origin", "with --remote: Origin a browser-based client may send (repeatable); other origins get 403")
	tlsCert := fs.String("tls-cert", "", "with --remote: serve HTTPS with this certificate (PEM)")
	tlsKey := fs.String("tls-key", "", "with --remote: private key for --tls-cert")
	upstreamCA := fs.String("upstream-ca", "", "with --remote: PEM bundle trusted for the upstream, in addition to the system roots")
	insecure := fs.Bool("insecure-no-auth", false, "with --remote: allow listening beyond loopback without --token-env")
	_ = fs.Parse(args)
	if fs.NArg() == 0 && *remote == "" {
		return 2, errors.New("usage: holdfast guard [flags] -- <mcp server command> [args...]\n       holdfast guard --remote https://mcp.example.com/mcp --listen 127.0.0.1:8787 [flags]")
	}
	if *pinMode != "enforce" && *pinMode != "warn" {
		return 2, fmt.Errorf("--pin-mode must be enforce or warn, got %q", *pinMode)
	}
	r, err := rules(*rulesPath)
	if err != nil {
		return 2, err
	}
	logw := os.Stderr
	if *logPath != "" {
		f, err := os.OpenFile(*logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return 2, err
		}
		defer func() { _ = f.Close() }()
		logw = f
	}
	g := &guard.Guard{Rules: r, BlockDangerous: *dangerous, BlockOutputInjection: *output, Log: logw,
		PinFile: *pinPath, PinUpdate: *pinUpdate, PinWarn: *pinMode == "warn", BlockSecrets: *blockSecrets}
	if len(allowHosts) > 0 {
		g.Firewall = &approvals.Policy{AllowHosts: allowHosts}
	}
	if err := g.LoadPins(); err != nil { // fail before starting the server, not mid-session
		return 2, err
	}
	if *tripwires != "" {
		b, err := os.ReadFile(*tripwires)
		if err != nil {
			return 2, err
		}
		for _, l := range strings.Split(string(b), "\n") {
			if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
				g.Decoys = append(g.Decoys, l)
			}
		}
	}
	if *policyAgent != "" {
		srv, tok := os.Getenv("HOLDFAST_URL"), os.Getenv("HOLDFAST_TOKEN")
		if srv == "" || tok == "" || *policyEvery < time.Second {
			return 2, errors.New("--policy-agent needs HOLDFAST_URL and HOLDFAST_TOKEN, and --policy-interval of at least 1s")
		}
		g.DenyAll.Store(*failClosed) // fail closed until the first answer
		go pollGuardPolicy(ctx, g, srv, tok, *policyAgent, *policyEvery, *failClosed)
	}
	if *remote != "" {
		return serveGateway(ctx, g, gatewayOpts{upstream: *remote, legacy: *legacy, listen: *listen, upstreamAuthEnv: *upstreamAuthEnv,
			passthrough: *passthrough, tokenEnv: *tokenEnv, origins: origins, tlsCert: *tlsCert, tlsKey: *tlsKey, upstreamCA: *upstreamCA, insecure: *insecure})
	}
	cmd := exec.CommandContext(ctx, fs.Arg(0), fs.Args()[1:]...) //nolint:gosec // G204: the operator names the server to wrap
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		return 2, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return 2, err
	}
	if err := cmd.Start(); err != nil {
		return 2, fmt.Errorf("start %s: %w", fs.Arg(0), err)
	}
	_ = g.Proxy(os.Stdin, os.Stdout, in, out) // ends when either side closes
	if err := cmd.Wait(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode(), nil
		}
		return 2, err
	}
	return 0, nil
}
