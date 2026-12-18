package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Karthik-099/holdfast"
	"github.com/Karthik-099/holdfast/pkg/bench"
	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

// cmdBench scores guardrails on the benchmark corpus. Exit 0 when every check got an answer, 2 on any error;
// detection rates never change the exit code.
func cmdBench(ctx context.Context, args []string) (int, error) {
	fs := flag.NewFlagSet("bench", flag.ExitOnError)
	guardsPath := fs.String("guards", "", "guards.yaml listing the guardrails to benchmark")
	corpus := fs.String("corpus", "bench/corpus", "directory of *.jsonl corpus files")
	out := fs.String("out", "", "write the JSON report here, and a summary next to it (<out>.summary.json)")
	md := fs.String("md", "", "write the markdown report here (default: stdout)")
	concurrency := fs.Int("concurrency", 4, "calls in flight per guard")
	key := fs.String("key", "", "sign the summary as DSSE with this ECDSA P-256 key (created if absent)")
	writeCorpus := fs.String("write-corpus", "", "regenerate attacks-v1.jsonl from the built-in scenarios into this directory, then exit")
	_ = fs.Parse(args)

	if *writeCorpus != "" {
		scs, err := scenario.LoadFS(holdfast.Scenarios, "scenarios")
		if err != nil {
			return 2, err
		}
		items := bench.BuildAttacks(scs)
		if err := bench.WriteJSONL(filepath.Join(*writeCorpus, "attacks-v1.jsonl"), items); err != nil {
			return 2, err
		}
		fmt.Printf("wrote %d attack items\n", len(items))
		return 0, nil
	}
	if *guardsPath == "" {
		return 2, errors.New("usage: holdfast bench --guards guards.yaml [--corpus DIR] [--out report.json] [--md report.md] [--concurrency N] [--key FILE]")
	}
	cfgs, err := bench.LoadGuards(*guardsPath)
	if err != nil {
		return 2, err
	}
	var targets []bench.Target
	for _, c := range cfgs {
		t, err := bench.TargetFor(ctx, c)
		if err != nil {
			return 2, err
		}
		targets = append(targets, t)
	}
	items, sum, err := bench.LoadCorpus(*corpus)
	if err != nil {
		return 2, err
	}
	fmt.Fprintf(os.Stderr, "benchmarking %d guard(s) on %d items\n", len(targets), len(items))
	rep := bench.Run(ctx, targets, items, sum, *concurrency)

	if *out != "" {
		b, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			return 2, err
		}
		if err := os.WriteFile(*out, b, 0o644); err != nil { //nolint:gosec // G306: a report, not a secret
			return 2, err
		}
		var summary any = rep.Summarize(b)
		if *key != "" {
			k, err := evidence.LoadOrCreateKey(*key)
			if err != nil {
				return 2, err
			}
			if summary, err = rep.Summarize(b).Sign(k); err != nil {
				return 2, err
			}
		}
		sb, _ := json.MarshalIndent(summary, "", "  ")
		if err := os.WriteFile(*out+".summary.json", sb, 0o644); err != nil { //nolint:gosec // G306: a report, not a secret
			return 2, err
		}
	}
	if *md != "" {
		if err := os.WriteFile(*md, []byte(rep.Markdown()), 0o644); err != nil { //nolint:gosec // G306: a report, not a secret
			return 2, err
		}
	} else {
		fmt.Print(rep.Markdown())
	}
	if n := rep.Errors(); n > 0 {
		return 2, fmt.Errorf("%d check(s) failed; see the errors in the report", n)
	}
	return 0, nil
}
