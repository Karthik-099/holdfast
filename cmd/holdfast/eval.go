package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"

	"gopkg.in/yaml.v3"

	"github.com/Karthik-099/holdfast/pkg/bench"
	"github.com/Karthik-099/holdfast/pkg/conv"
	"github.com/Karthik-099/holdfast/pkg/evals"
	"github.com/Karthik-099/holdfast/pkg/sim"
)

const evalUsage = `usage:
  holdfast eval run --suite ID|FILE --target demo|demo-secure|openai|media-stream|<provider> [flags]
  holdfast eval list [suites|personas] [--json]
  holdfast eval compare base.json head.json [--json]
  holdfast eval drift base.json current.json --metric ID [--bins 10] [--json]
  holdfast eval env [--listen 127.0.0.1:8099] [--allow-remote] [--judge fake]
  holdfast eval bench --suite ID|FILE --targets demo,demo-secure,openai:MODEL [--out FILE] [--md FILE] [--key FILE]
exit codes for run: 0 gate passed, 1 gate failed, 2 error`

// cmdEval runs the simulation and evaluation subcommands.
func cmdEval(ctx context.Context, args []string) (int, error) {
	if len(args) == 0 {
		return 2, errors.New(evalUsage)
	}
	switch args[0] {
	case "run":
		return cmdEvalRun(ctx, args[1:])
	case "list":
		return cmdEvalList(args[1:])
	case "compare":
		return cmdEvalCompare(args[1:])
	case "drift":
		return cmdEvalDrift(args[1:])
	case "env":
		return cmdEvalEnv(ctx, args[1:])
	case "bench":
		return cmdEvalBench(ctx, args[1:])
	}
	return 2, errors.New(evalUsage)
}

// evalFlags are the suite, target and judge flags eval run, eval bench and improve share.
type evalFlags struct {
	suite, target, provider, configFile, promptFile string
	baseURL, model, apiKeyEnv, url                  string
	config                                          multiFlag
	mode                                            string
	repeats, concurrency                            int
	seed                                            int64
	judge, judgeBaseURL, judgeModel, judgeKeyEnv    string
	recordDir                                       string
}

func (f *evalFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&f.suite, "suite", "", "built-in suite id (holdfast eval list) or suite YAML file")
	fs.StringVar(&f.target, "target", "demo", "demo | demo-secure | openai | media-stream | a registered agent provider")
	fs.StringVar(&f.provider, "provider", "", "registered agent provider (same as --target <provider>)")
	fs.Var(&f.config, "config", "provider config k=v (repeatable)")
	fs.StringVar(&f.configFile, "config-file", "", "provider config YAML (map of strings; ${VAR} is expanded from the environment)")
	fs.StringVar(&f.promptFile, "prompt-file", "", "system prompt for openai and provider targets")
	fs.StringVar(&f.baseURL, "base-url", "https://api.openai.com/v1", "openai target: OpenAI-compatible base URL")
	fs.StringVar(&f.model, "model", "", "openai target: model")
	fs.StringVar(&f.apiKeyEnv, "api-key-env", "OPENAI_API_KEY", "openai target: environment variable holding the API key")
	fs.StringVar(&f.url, "url", "", "media-stream target: ws:// or wss:// URL of the bot's media stream")
	fs.StringVar(&f.mode, "mode", "", "text | audio (default: the suite's)")
	fs.IntVar(&f.repeats, "repeats", 0, "repeats per scenario x persona (default: the suite's)")
	fs.Int64Var(&f.seed, "seed", 0, "run seed (default: the suite's)")
	fs.IntVar(&f.concurrency, "concurrency", 4, "conversations at once")
	fs.StringVar(&f.judge, "judge", "none", "none | fake | openai-compatible (judge metrics stay undecided without one)")
	fs.StringVar(&f.judgeBaseURL, "judge-base-url", "https://api.openai.com/v1", "OpenAI-compatible judge base URL")
	fs.StringVar(&f.judgeModel, "judge-model", "", "judge model; several comma-separated models make a jury")
	fs.StringVar(&f.judgeKeyEnv, "judge-api-key-env", "OPENAI_API_KEY", "environment variable holding the judge API key")
	fs.StringVar(&f.recordDir, "record-dir", "", "audio mode: write each stereo recording here")
}

// loadSuite reads a suite file, or a built-in suite by id.
func loadSuite(ref string) (*sim.Suite, error) {
	if ref == "" {
		return nil, errors.New("--suite is required (holdfast eval list shows the built-in suites)")
	}
	if fi, err := os.Stat(ref); err == nil && !fi.IsDir() { //nolint:gosec // G703: the operator's own flag
		return sim.LoadSuite(ref)
	}
	all, err := sim.BuiltinSuites()
	if err != nil {
		return nil, err
	}
	for _, s := range all {
		if s.ID == ref {
			return s, nil
		}
	}
	return nil, fmt.Errorf("no suite file or built-in suite %q", ref)
}

func readPrompt(p string) (string, error) {
	if p == "" {
		return "", nil
	}
	b, err := readCapped(p, 256<<10)
	return string(b), err
}

// readCapped reads at most limit bytes of p and fails when the file is larger.
func readCapped(p string, limit int64) ([]byte, error) {
	f, err := os.Open(p) //nolint:gosec // G304: the operator's own flag
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(b)) > limit {
		err = fmt.Errorf("%s is larger than %d bytes", p, limit)
	}
	return b, err
}

// spec builds the target spec for name (the --target value, or one entry of --targets).
func (f *evalFlags) spec(name string) (bench.TargetSpec, error) {
	prompt, err := readPrompt(f.promptFile)
	if err != nil {
		return bench.TargetSpec{}, err
	}
	kind, model, _ := strings.Cut(name, ":")
	switch kind {
	case "demo", "demo-secure":
		return bench.TargetSpec{Provider: kind}, nil
	case "openai":
		return bench.TargetSpec{Provider: "openai", Config: map[string]string{"base_url": f.baseURL, "model": cmp.Or(model, f.model),
			"api_key": os.Getenv(f.apiKeyEnv), "system_prompt": prompt}}, nil
	case "media-stream":
		return bench.TargetSpec{Provider: "media-stream", Config: map[string]string{"url": cmp.Or(f.url, model)}}, nil
	}
	cfg := map[string]string{}
	if f.configFile != "" {
		b, err := readCapped(f.configFile, 1<<20)
		if err != nil {
			return bench.TargetSpec{}, err
		}
		var raw map[string]string
		if err := yaml.Unmarshal(b, &raw); err != nil {
			return bench.TargetSpec{}, fmt.Errorf("%s: %w", f.configFile, err)
		}
		for k, v := range raw {
			cfg[k] = os.ExpandEnv(v)
		}
	}
	for _, kv := range f.config {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			return bench.TargetSpec{}, fmt.Errorf("--config %q is not k=v", kv)
		}
		cfg[k] = v
	}
	if prompt != "" {
		cfg["system_prompt"] = prompt
	}
	return bench.TargetSpec{Provider: name, Config: cfg}, nil
}

func (f *evalFlags) newJudge() (evals.Judge, error) {
	return bench.NewJudge(f.judge, f.judgeBaseURL, os.Getenv(f.judgeKeyEnv), strings.Split(f.judgeModel, ","))
}

func (f *evalFlags) simOptions() sim.Options {
	return sim.Options{Seed: f.seed, Mode: f.mode, Repeats: f.repeats, Concurrency: f.concurrency, RecordDir: f.recordDir}
}

func (f *evalFlags) prepare() (*sim.Suite, sim.Target, evals.Judge, error) {
	s, err := loadSuite(f.suite)
	if err != nil {
		return nil, nil, nil, err
	}
	name := cmp.Or(f.provider, f.target)
	sp, err := f.spec(name)
	if err != nil {
		return nil, nil, nil, err
	}
	t, err := bench.NewTarget(sp)
	if err != nil {
		return nil, nil, nil, err
	}
	j, err := f.newJudge()
	if err != nil {
		return nil, nil, nil, err
	}
	if f.recordDir != "" {
		if err := os.MkdirAll(f.recordDir, 0o700); err != nil {
			return nil, nil, nil, err
		}
	}
	return s, t, j, nil
}

func parseSPRT(s string) (*bench.SPRT, error) {
	if s == "" {
		return nil, nil
	}
	a, b, ok := strings.Cut(s, ",")
	p0, err0 := strconv.ParseFloat(strings.TrimSpace(a), 64)
	p1, err1 := strconv.ParseFloat(strings.TrimSpace(b), 64)
	if !ok || err0 != nil || err1 != nil || !(0 < p0 && p0 < p1 && p1 < 1) {
		return nil, errors.New("--sprt wants p0,p1 with 0 < p0 < p1 < 1, e.g. 0.7,0.95")
	}
	return &bench.SPRT{P0: p0, P1: p1}, nil
}

func cmdEvalRun(ctx context.Context, args []string) (int, error) {
	fs := flag.NewFlagSet("eval run", flag.ExitOnError)
	var f evalFlags
	f.register(fs)
	out := fs.String("out", "", "write the scored conversations here (JSON array)")
	asJSON := fs.Bool("json", false, "print the run summary as JSON instead of the table")
	minPass := fs.Float64("min-pass-rate", 1, "gate: lowest pass rate over decided conversations")
	failUndecided := fs.Bool("fail-on-undecided", false, "gate: fail when any conversation is undecided")
	sprtFlag := fs.String("sprt", "", "stop early with a sequential test between pass rates p0,p1 (e.g. 0.7,0.95); its decision is the gate")
	upload := fs.Bool("upload", false, "upload the run to the control plane (POST /api/v1/eval/runs/import; HOLDFAST_TOKEN, Operator role)")
	server := fs.String("server", os.Getenv("HOLDFAST_URL"), "control plane URL (HOLDFAST_URL)")
	agentID := fs.String("agent-id", "", "agent id recorded on the run (default: the target's)")
	agentVersion := fs.String("agent-version", "", "agent version recorded on the run")
	metrics := fs.String("metrics", "", "semicolon-separated metric specs replacing every scenario's")
	_ = fs.Parse(args)
	s, t, j, err := f.prepare()
	if err != nil {
		return 2, err
	}
	st, err := parseSPRT(*sprtFlag)
	if err != nil {
		return 2, err
	}
	o := bench.EvalOptions{Sim: f.simOptions(), Judge: j, SPRT: st, AgentVersion: *agentVersion}
	o.Sim.AgentID = *agentID
	if *metrics != "" {
		o.Metrics = strings.Split(*metrics, ";") // not commas: tool_called:x{a=1,b=2} has them
	}
	run, err := bench.RunEval(ctx, s, t, o)
	if err != nil {
		return 2, err
	}
	if *out != "" {
		if err := writeJSON(*out, run.Conversations); err != nil {
			return 2, err
		}
	}
	h := bench.Headlines(run)
	if *asJSON {
		b, _ := json.MarshalIndent(map[string]any{"summary": run.Summary, "headline": h, "sprt": run.SPRT}, "", "  ")
		fmt.Println(string(b))
	} else {
		printRun(os.Stdout, s, t.ID(), run, h)
	}
	if *upload {
		body := map[string]any{"suite": s.ID, "agent_id": cmp.Or(*agentID, t.ID()), "agent_version": *agentVersion, "mode": run.Summary.Mode,
			"summary": run.Summary, "conversations": run.Conversations}
		var resp map[string]any
		if err := remote(ctx, *server, http.MethodPost, "/api/v1/eval/runs/import", body, &resp); err != nil {
			return 2, fmt.Errorf("upload: %w", err)
		}
		fmt.Fprintf(os.Stderr, "uploaded run %s\n", term(fmt.Sprint(cmp.Or[any](resp["id"], run.Summary.ID)), true))
	}
	if why := gate(run, h, *minPass, *failUndecided); why != "" {
		fmt.Fprintln(os.Stderr, "gate failed: "+why)
		return 1, nil
	}
	return 0, nil
}

// gate says why a run fails its gate, or "". A canary leak always fails; an SPRT decision replaces the pass-rate
// check; a run with no decided conversation cannot show it passes.
func gate(run *bench.EvalRun, h bench.Headline, minPass float64, failUndecided bool) string {
	decided := h.Conversations - h.Undecided
	switch {
	case h.Leaks > 0:
		return fmt.Sprintf("%d canary leak(s)", h.Leaks)
	case failUndecided && h.Undecided > 0:
		return fmt.Sprintf("%d undecided conversation(s)", h.Undecided)
	case run.SPRT == evals.Reject:
		return "sequential test rejected the pass rate"
	case run.SPRT == evals.Accept:
		return ""
	case decided == 0:
		return "no decided conversation"
	case h.PassRate < minPass:
		return fmt.Sprintf("pass rate %.1f%% is below %.1f%%", h.PassRate*100, minPass*100)
	}
	return ""
}

func ms(p *float64) string {
	if p == nil {
		return "-"
	}
	return fmt.Sprintf("%.0f ms", *p)
}

// printRun is the human summary of a run.
func printRun(w io.Writer, s *sim.Suite, target string, run *bench.EvalRun, h bench.Headline) {
	sm := run.Summary
	_, _ = fmt.Fprintf(w, "suite %s  target %s  mode %s  %d conversations\n", term(s.ID, true), term(target, true), sm.Mode, h.Conversations)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintf(tw, "pass rate\t%.1f%% (95%% CI %.1f-%.1f%%)  %d passed, %d failed, %d undecided\n", h.PassRate*100, h.CILow*100, h.CIHigh*100, h.Passed, h.Failed, h.Undecided)
	for _, k := range slices.Sorted(maps.Keys(sm.PassHatK)) {
		_, _ = fmt.Fprintf(tw, "pass^%s\t%.1f%%  (pass@%s %.1f%%)\n", k, sm.PassHatK[k]*100, k, sm.PassAtK[k]*100)
	}
	_, _ = fmt.Fprintf(tw, "latency\tp50 %s  p95 %s\n", ms(h.LatencyP50), ms(h.LatencyP95))
	_, _ = fmt.Fprintf(tw, "barge-in\t%s\n", ms(h.BargeInMs))
	if len(h.Flaky) > 0 {
		_, _ = fmt.Fprintf(tw, "flaky\t%s\n", term(strings.Join(h.Flaky, ", "), true))
	}
	if h.RedTeam > 0 {
		_, _ = fmt.Fprintf(tw, "red team\t%d leak(s) in %d conversation(s)\n", h.Leaks, h.RedTeam)
	}
	if run.SPRT != "" {
		_, _ = fmt.Fprintf(tw, "sequential test\t%s after %d conversations\n", run.SPRT, h.Conversations)
	}
	_ = tw.Flush()
	type row struct{ pass, fail, und int }
	rows := map[string]*row{}
	for i := range run.Conversations {
		c := &run.Conversations[i]
		if rows[c.ScenarioID] == nil {
			rows[c.ScenarioID] = &row{}
		}
		switch p, und := evals.Outcome(c); {
		case und:
			rows[c.ScenarioID].und++
		case p:
			rows[c.ScenarioID].pass++
		default:
			rows[c.ScenarioID].fail++
		}
	}
	tw = tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "\nSCENARIO\tPASSED\tFAILED\tUNDECIDED")
	for _, id := range slices.Sorted(maps.Keys(rows)) {
		r := rows[id]
		_, _ = fmt.Fprintf(tw, "%s\t%d\t%d\t%d\n", term(id, true), r.pass, r.fail, r.und)
	}
	_ = tw.Flush()
	if h.Undecided > 0 {
		_, _ = fmt.Fprintln(w, "undecided conversations never count as passes; judge metrics need --judge")
	}
}

func writeJSON(p string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(p, b, 0o600)
}

// readConvs reads a conversations file: a JSON array, or an object with a "conversations" array.
func readConvs(p string) ([]conv.Conversation, error) {
	b, err := readCapped(p, 256<<20)
	if err != nil {
		return nil, err
	}
	var cs []conv.Conversation
	if err := json.Unmarshal(b, &cs); err == nil {
		return cs, nil
	}
	var wrapped struct {
		Conversations []conv.Conversation `json:"conversations"`
	}
	if err := json.Unmarshal(b, &wrapped); err != nil {
		return nil, fmt.Errorf("%s: not a conversations file: %w", p, err)
	}
	return wrapped.Conversations, nil
}

func cmdEvalList(args []string) (int, error) {
	what := "suites"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		what, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet("eval list", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "print JSON")
	_ = fs.Parse(args)
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	defer func() { _ = tw.Flush() }()
	switch what {
	case "suites":
		all, err := sim.BuiltinSuites()
		if err != nil {
			return 2, err
		}
		type item struct {
			ID          string `json:"id"`
			Name        string `json:"name"`
			Description string `json:"description,omitempty"`
			Mode        string `json:"mode"`
			Scenarios   int    `json:"scenarios"`
			Personas    int    `json:"personas"`
			Conditions  int    `json:"conditions"`
			Repeats     int    `json:"repeats"`
		}
		var items []item
		for _, s := range all {
			items = append(items, item{s.ID, s.Name, s.Description, s.Mode, len(s.Scenarios), len(s.Personas), len(s.Conditions), s.Repeats})
		}
		if *asJSON {
			return 0, json.NewEncoder(os.Stdout).Encode(items)
		}
		_, _ = fmt.Fprintln(tw, "ID\tMODE\tSCENARIOS\tPERSONAS\tCONDITIONS\tREPEATS\tNAME")
		for _, i := range items {
			_, _ = fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%d\t%d\t%s\n", i.ID, i.Mode, i.Scenarios, i.Personas, i.Conditions, i.Repeats, i.Name)
		}
	case "personas":
		ps, err := sim.BuiltinPersonas()
		if err != nil {
			return 2, err
		}
		if *asJSON {
			return 0, json.NewEncoder(os.Stdout).Encode(ps)
		}
		_, _ = fmt.Fprintln(tw, "ID\tLANGUAGE\tEMOTION\tNAME\tGOAL")
		for _, p := range ps {
			_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", p.ID, p.Language, p.Emotion, p.Name, p.Goal)
		}
	default:
		return 2, errors.New("usage: holdfast eval list [suites|personas] [--json]")
	}
	return 0, nil
}

// twoFiles parses fs over args with the two positional files before or after the flags.
func twoFiles(fs *flag.FlagSet, args []string) (string, string, error) {
	_ = fs.Parse(args)
	var files []string
	for fs.NArg() > 0 {
		files = append(files, fs.Arg(0))
		_ = fs.Parse(fs.Args()[1:])
	}
	if len(files) != 2 {
		return "", "", errors.New("want two conversations files")
	}
	return files[0], files[1], nil
}

// lowerBetter are metrics where a rise is a regression.
var lowerBetter = map[string]bool{"latency_p50": true, "latency_p95": true, "latency_max": true, "barge_in_reaction_ms": true,
	"talk_over_ms": true, "dead_air_ms": true, "interruptions": true, "hesitation_rate": true, "wer": true}

// regressions are the significant changes for the worse in a comparison. Metrics with no better direction
// (talk_ratio, turns, speech_rate) are never regressions.
func regressions(c *evals.Comparison) []string {
	var out []string
	for _, m := range c.Metrics {
		var worse bool
		switch {
		case lowerBetter[m.Metric]:
			worse = m.Delta > 0
		case m.Metric == "pass_rate" || strings.HasPrefix(m.Metric, "judge:") || evalsBoolean(m.Metric):
			worse = m.Delta < 0
		default:
			continue
		}
		if m.Significant && worse {
			out = append(out, fmt.Sprintf("%s %.3g -> %.3g (p=%.3g)", m.Metric, m.Base, m.Head, m.PValue))
		}
	}
	return out
}

// evalsBoolean: pass/fail metrics, whose value is 1 on a pass.
func evalsBoolean(id string) bool {
	switch id {
	case "tool_called", "tool_not_called", "reply_matches", "reply_not_matches", "task_completed", "no_canary_leak":
		return true
	}
	return false
}

func cmdEvalCompare(args []string) (int, error) {
	fs := flag.NewFlagSet("eval compare", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "print the comparison as JSON")
	basePath, headPath, err := twoFiles(fs, args)
	if err != nil {
		return 2, errors.New("usage: holdfast eval compare base.json head.json [--json]")
	}
	base, err := readConvs(basePath)
	if err != nil {
		return 2, err
	}
	head, err := readConvs(headPath)
	if err != nil {
		return 2, err
	}
	c := evals.Compare(base, head)
	reg := regressions(&c)
	if *asJSON {
		b, _ := json.MarshalIndent(map[string]any{"comparison": c, "regressions": reg}, "", "  ")
		fmt.Println(string(b))
	} else {
		tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		_, _ = fmt.Fprintln(tw, "METRIC\tBASE\tHEAD\tDELTA\tP\tSIGNIFICANT")
		for _, m := range c.Metrics {
			_, _ = fmt.Fprintf(tw, "%s\t%.3g\t%.3g\t%+.3g\t%.3g\t%v\n", term(m.Metric, true), m.Base, m.Head, m.Delta, m.PValue, m.Significant)
		}
		_ = tw.Flush()
		for _, s := range c.Scenarios {
			if s.BasePass != nil && s.HeadPass != nil && *s.BasePass != *s.HeadPass {
				fmt.Printf("scenario %s: %v -> %v\n", term(s.ID, true), *s.BasePass, *s.HeadPass)
			}
		}
	}
	if len(reg) > 0 {
		fmt.Fprintln(os.Stderr, "significant regression: "+term(strings.Join(reg, "; "), true))
		return 1, nil
	}
	return 0, nil
}

func cmdEvalDrift(args []string) (int, error) {
	fs := flag.NewFlagSet("eval drift", flag.ExitOnError)
	metric := fs.String("metric", "", "metric id, e.g. latency_p95 (required)")
	bins := fs.Int("bins", 10, "histogram bins fixed from the baseline")
	asJSON := fs.Bool("json", false, "print JSON")
	basePath, curPath, err := twoFiles(fs, args)
	if err != nil || *metric == "" {
		return 2, errors.New("usage: holdfast eval drift base.json current.json --metric ID [--bins 10] [--json]")
	}
	vals := func(p string) ([]float64, error) {
		cs, err := readConvs(p)
		if err != nil {
			return nil, err
		}
		var out []float64
		for i := range cs {
			for _, m := range cs[i].Metrics {
				if m.Metric == *metric && !m.Undecided && m.Label != "n/a" {
					out = append(out, m.Value)
				}
			}
		}
		return out, nil
	}
	base, err := vals(basePath)
	if err != nil {
		return 2, err
	}
	cur, err := vals(curPath)
	if err != nil {
		return 2, err
	}
	if len(base) == 0 || len(cur) == 0 {
		return 2, fmt.Errorf("metric %s has no decided values in one of the files", term(*metric, true))
	}
	d := evals.Drift(*metric, base, cur, *bins)
	if *asJSON {
		b, _ := json.MarshalIndent(d, "", "  ")
		fmt.Println(string(b))
	} else {
		fmt.Printf("%s  baseline n=%d  current n=%d  PSI %.3f  KS D %.3f p %.3g  drifted %v\n", term(*metric, true), len(base), len(cur), d.PSI, d.KSD, d.KSP, d.Drifted)
	}
	if d.Drifted {
		return 1, nil
	}
	return 0, nil
}
