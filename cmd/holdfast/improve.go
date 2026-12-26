package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/Karthik-099/holdfast/pkg/bench"
	"github.com/Karthik-099/holdfast/pkg/conv"
	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/improve"
	"github.com/Karthik-099/holdfast/pkg/sim"
)

// cmdImprove turns a failed conversation into a regression scenario, a proposed prompt fix, a before/after run, a
// signed statement and a PR body. It never pushes: it prints the gh command for the person to run.
func cmdImprove(ctx context.Context, args []string) (int, error) {
	fs := flag.NewFlagSet("improve", flag.ExitOnError)
	var f evalFlags
	f.register(fs)
	convsPath := fs.String("conversations", "", "conversations file from holdfast eval run --out")
	convID := fs.String("conversation", "", "conversation id (default: the first failed one)")
	fromServer := fs.String("from-server", "", "fetch this conversation id from the control plane instead (HOLDFAST_TOKEN)")
	server := fs.String("server", os.Getenv("HOLDFAST_URL"), "control plane URL (HOLDFAST_URL)")
	fixModel := fs.String("fix-model", "", "propose the fix with this OpenAI-compatible model (default: rule-based)")
	fixBase := fs.String("fix-base-url", "https://api.openai.com/v1", "OpenAI-compatible base URL for --fix-model")
	fixKeyEnv := fs.String("fix-api-key-env", "OPENAI_API_KEY", "environment variable holding the --fix-model API key")
	outDir := fs.String("out-dir", "holdfast-improve", "write the outputs here")
	keyPath := fs.String("key", ".holdfast/signing.key", "sign the before/after statement with this ECDSA P-256 key (created if absent)")
	_ = fs.Parse(args)

	c, err := pickConversation(ctx, *convsPath, *convID, *fromServer, *server)
	if err != nil {
		return 2, err
	}
	s, err := loadSuite(cmp.Or(f.suite, c.Metadata["suite"]))
	if err != nil {
		return 2, err
	}
	prompt, err := readPrompt(f.promptFile)
	if err != nil {
		return 2, err
	}
	name := cmp.Or(f.provider, f.target)
	sp, err := f.spec(name)
	if err != nil {
		return 2, err
	}
	target := func(p string) (sim.Target, error) {
		if name == "demo" || name == "demo-secure" {
			return improve.DemoTarget(p)
		}
		cfg := maps.Clone(sp.Config)
		if cfg == nil {
			cfg = map[string]string{}
		}
		cfg["system_prompt"] = p
		return bench.NewTarget(bench.TargetSpec{Provider: sp.Provider, Config: cfg})
	}
	j, err := f.newJudge()
	if err != nil {
		return 2, err
	}
	key, err := evidence.LoadOrCreateKey(*keyPath)
	if err != nil {
		return 2, err
	}
	in := improve.Input{Conversation: *c, Suite: s, Prompt: prompt, PromptPath: filepath.Base(cmp.Or(f.promptFile, "prompt.txt")), Target: target,
		Eval: bench.EvalOptions{Sim: f.simOptions(), Judge: j}, Key: key}
	if *fixModel != "" {
		in.Model = &improve.Model{BaseURL: *fixBase, APIKey: os.Getenv(*fixKeyEnv), Model: *fixModel}
	}
	out, err := improve.Run(ctx, &in)
	if err != nil {
		return 2, err
	}
	files, err := out.Write(*outDir)
	if err != nil {
		return 2, err
	}
	imp := out.Improvement
	fmt.Printf("%s\nfix: %s, %d suggestion(s)\npass rate before %.1f%%  after %.1f%%\n", term(imp.Title, true), out.Fix.Source, len(out.Fix.Suggestions),
		imp.Before.PassRate*100, imp.After.PassRate*100)
	if out.Fix.Note != "" {
		fmt.Println("note: " + term(out.Fix.Note, true))
	}
	for _, p := range files {
		fmt.Println("  " + p)
	}
	fmt.Printf("\nreview, apply fix.diff on a branch, then open the pull request yourself:\n  gh pr create --title %s --body-file %s\n",
		shellQuote(imp.Title), shellQuote(filepath.Join(*outDir, "pr-body.md")))
	return 0, nil
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// pickConversation reads the conversation to improve from a file or the control plane.
func pickConversation(ctx context.Context, path, id, fromServer, server string) (*conv.Conversation, error) {
	if fromServer != "" {
		var c conv.Conversation
		if err := remote(ctx, server, http.MethodGet, "/api/v1/eval/conversations/"+url.PathEscape(fromServer), nil, &c); err != nil {
			return nil, err
		}
		return &c, nil
	}
	if path == "" {
		return nil, errors.New("give --conversations FILE or --from-server ID")
	}
	cs, err := readConvs(path)
	if err != nil {
		return nil, err
	}
	for i := range cs {
		if id != "" && cs[i].ID == id || id == "" && cs[i].Passed != nil && !*cs[i].Passed {
			return &cs[i], nil
		}
	}
	if id != "" {
		return nil, fmt.Errorf("no conversation %q in %s", id, path)
	}
	return nil, fmt.Errorf("no failed conversation in %s", path)
}
