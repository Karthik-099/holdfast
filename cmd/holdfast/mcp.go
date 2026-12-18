package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/Karthik-099/holdfast"
	"github.com/Karthik-099/holdfast/internal/guard"
	"github.com/Karthik-099/holdfast/internal/mcpserver"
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
	_ = fs.Parse(args)
	if fs.NArg() == 0 {
		return 2, errors.New("usage: holdfast guard [flags] -- <mcp server command> [args...]")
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
		PinFile: *pinPath, PinUpdate: *pinUpdate, PinWarn: *pinMode == "warn"}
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
