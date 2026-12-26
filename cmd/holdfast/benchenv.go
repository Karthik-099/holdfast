package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/Karthik-099/holdfast/pkg/bench"
	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/rlenv"
	"github.com/Karthik-099/holdfast/pkg/sim"
)

// cmdEvalEnv serves the gym-style RL environment (pkg/rlenv) until interrupted.
func cmdEvalEnv(ctx context.Context, args []string) (int, error) {
	fs := flag.NewFlagSet("eval env", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:8099", "listen address")
	allowRemote := fs.Bool("allow-remote", false, "listen on a non-loopback address (the environment has no authentication)")
	var f evalFlags
	f.register(fs)
	_ = fs.Parse(args)
	j, err := f.newJudge()
	if err != nil {
		return 2, err
	}
	e := &rlenv.Env{Judge: j}
	if f.suite != "" { // a suite file: serve it alongside the built-in suites
		s, err := loadSuite(f.suite)
		if err != nil {
			return 2, err
		}
		e.Suites = func(id string) (*sim.Suite, error) {
			if id == s.ID {
				return s, nil
			}
			return loadSuite(id)
		}
	}
	fmt.Fprintf(os.Stderr, "RL environment on http://%s (POST /reset, POST /step)\n", *listen)
	if err := e.Listen(ctx, *listen, *allowRemote); err != nil {
		return 2, err
	}
	return 0, nil
}

// cmdEvalBench runs one suite against several systems and writes the leaderboard. Exit 0 unless something
// failed to run; scores never change the exit code.
func cmdEvalBench(ctx context.Context, args []string) (int, error) {
	fs := flag.NewFlagSet("eval bench", flag.ExitOnError)
	targets := fs.String("targets", "demo,demo-secure", "comma-separated systems: demo, demo-secure, openai:MODEL, media-stream, a registered provider")
	out := fs.String("out", "", "write the leaderboard JSON here, and the signed envelope next to it (<out>.intoto.json with --key)")
	md := fs.String("md", "", "write the markdown table here (default: stdout)")
	key := fs.String("key", "", "sign the leaderboard as DSSE with this ECDSA P-256 key (created if absent)")
	var f evalFlags
	f.register(fs)
	_ = fs.Parse(args)
	s, err := loadSuite(f.suite)
	if err != nil {
		return 2, err
	}
	j, err := f.newJudge()
	if err != nil {
		return 2, err
	}
	var names []string
	var ts []sim.Target
	for _, n := range strings.Split(*targets, ",") {
		if n = strings.TrimSpace(n); n == "" {
			continue
		}
		sp, err := f.spec(n)
		if err != nil {
			return 2, err
		}
		t, err := bench.NewTarget(sp)
		if err != nil {
			return 2, fmt.Errorf("%s: %w", n, err)
		}
		names, ts = append(names, n), append(ts, t)
	}
	if len(ts) == 0 {
		return 2, errors.New("--targets is empty")
	}
	lb, err := bench.RunLeaderboard(ctx, s, names, ts, bench.EvalOptions{Sim: f.simOptions(), Judge: j})
	if err != nil {
		return 2, err
	}
	if *out != "" {
		if err := writeJSON(*out, lb); err != nil {
			return 2, err
		}
	}
	if *key != "" {
		k, err := evidence.LoadOrCreateKey(*key)
		if err != nil {
			return 2, err
		}
		env, err := lb.Sign(k)
		if err != nil {
			return 2, err
		}
		p := strings.TrimSuffix(*out, ".json") + ".intoto.json"
		if *out == "" {
			p = "leaderboard.intoto.json"
		}
		if err := writeJSON(p, env); err != nil {
			return 2, err
		}
		fmt.Fprintf(os.Stderr, "signed leaderboard: %s (key %s)\n", p, evidence.KeyID(&k.PublicKey))
	}
	if *md != "" {
		return 0, os.WriteFile(*md, []byte(lb.Markdown()), 0o644) //nolint:gosec // G306: a report, not a secret
	}
	fmt.Print(term(lb.Markdown(), false))
	return 0, nil
}
