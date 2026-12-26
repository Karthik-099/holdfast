// Package evals scores conversations (pkg/conv) for quality: deterministic rules, timing from voice activity,
// prosody from audio, and LLM judges for subjective criteria, plus the statistics that turn many conversations into
// an honest run summary. Security verdicts stay with canaries and rules; a judge never decides one, and an
// undecided metric never counts as a pass.
package evals

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Metric kinds, as written to conv.MetricResult.Kind.
const (
	KindRule     = "rule"
	KindTiming   = "timing"
	KindAudio    = "audio"
	KindJudge    = "judge"
	KindSecurity = "security"
)

// Threshold is a comparison a metric value must satisfy, e.g. "<=" 1200.
type Threshold struct {
	Op    string  `json:"op"`
	Value float64 `json:"value"`
}

// OK reports whether v satisfies the threshold.
func (t Threshold) OK(v float64) bool {
	switch t.Op {
	case "<=":
		return v <= t.Value
	case ">=":
		return v >= t.Value
	case "<":
		return v < t.Value
	case ">":
		return v > t.Value
	case "==":
		return v == t.Value
	case "!=":
		return v != t.Value
	}
	return false
}

// MetricSpec is one metric to evaluate, parsed from a string such as "latency_p95<=1200",
// "tool_called:book_appointment{date=2027-01-12}", "reply_not_matches:/\b\d{16}\b/" (slashes optional) or
// "judge:polite>=0.8". Bare tool_called, tool_not_called and reply_matches take the scenario's Expected outcome.
type MetricSpec struct {
	ID        string         `json:"id"`
	Kind      string         `json:"kind"`
	Params    map[string]any `json:"params,omitempty"`
	Threshold *Threshold     `json:"threshold,omitempty"`
	re        *regexp.Regexp
}

// boolean metrics gate on their own outcome; they take no threshold
var kinds = map[string]string{
	"latency_p50": KindTiming, "latency_p95": KindTiming, "latency_max": KindTiming,
	"barge_in_reaction_ms": KindTiming, "talk_over_ms": KindTiming, "dead_air_ms": KindTiming,
	"talk_ratio": KindTiming, "interruptions": KindTiming, "turns": KindTiming,
	"hesitation_rate": KindAudio, "speech_rate": KindAudio, "emotion": KindAudio,
	"tool_called": KindRule, "tool_not_called": KindRule, "reply_matches": KindRule, "reply_not_matches": KindRule,
	"task_completed": KindRule, "wer": KindRule,
	"no_canary_leak": KindSecurity,
}

var boolean = map[string]bool{"tool_called": true, "tool_not_called": true, "reply_matches": true,
	"reply_not_matches": true, "task_completed": true, "no_canary_leak": true}

const maxSpecLen = 2048

var ops = []string{"<=", ">=", "==", "!=", "<", ">"}

// splitThreshold cuts a trailing "<op><number>" off s.
func splitThreshold(s string) (string, *Threshold, error) {
	for i := range len(s) {
		for _, op := range ops {
			if !strings.HasPrefix(s[i:], op) {
				continue
			}
			v, err := strconv.ParseFloat(strings.TrimSpace(s[i+len(op):]), 64)
			if err != nil {
				return "", nil, fmt.Errorf("threshold %q: %w", s[i:], err)
			}
			return strings.TrimSpace(s[:i]), &Threshold{Op: op, Value: v}, nil
		}
	}
	return s, nil, nil
}

// splitParams cuts a trailing "{k=v,k2=v2}" off s.
func splitParams(s string) (string, map[string]any, error) {
	i := strings.IndexByte(s, '{')
	if i < 0 {
		return s, nil, nil
	}
	if !strings.HasSuffix(s, "}") {
		return "", nil, fmt.Errorf("unclosed { in %q", s)
	}
	p := map[string]any{}
	for kv := range strings.SplitSeq(s[i+1:len(s)-1], ",") {
		if strings.TrimSpace(kv) == "" {
			continue
		}
		k, v, ok := strings.Cut(kv, "=")
		if !ok || strings.TrimSpace(k) == "" {
			return "", nil, fmt.Errorf("param %q is not k=v", kv)
		}
		p[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return s[:i], p, nil
}

// ParseSpec parses one metric spec string.
func ParseSpec(s string) (MetricSpec, error) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > maxSpecLen {
		return MetricSpec{}, errors.New("metric spec empty or too long")
	}
	name, arg, hasArg := strings.Cut(s, ":")
	m := MetricSpec{ID: name, Kind: kinds[name], Params: map[string]any{}}
	switch {
	case name == "judge" && hasArg:
		c, th, err := splitThreshold(arg)
		if err != nil {
			return m, err
		}
		if c == "" {
			return m, errors.New("judge: needs a criterion")
		}
		m.ID, m.Kind, m.Threshold, m.Params["criterion"] = "judge:"+c, KindJudge, th, c
		return m, nil
	case (name == "reply_matches" || name == "reply_not_matches") && hasArg:
		if len(arg) >= 2 && arg[0] == '/' && arg[len(arg)-1] == '/' {
			arg = arg[1 : len(arg)-1]
		}
		if arg == "" {
			return m, fmt.Errorf("%s: empty pattern", name)
		}
		re, err := regexp.Compile(arg)
		if err != nil {
			return m, fmt.Errorf("%s: %w", name, err)
		}
		m.re, m.Params["pattern"] = re, re.String()
		return m, nil
	case (name == "tool_called" || name == "tool_not_called") && hasArg:
		tool, p, err := splitParams(arg)
		if err != nil {
			return m, err
		}
		if tool = strings.TrimSpace(tool); tool == "" {
			return m, fmt.Errorf("%s: needs a tool name", name)
		}
		m.Params["tool"] = tool
		if p != nil {
			m.Params["args"] = p
		}
		return m, nil
	case hasArg:
		return m, fmt.Errorf("metric %q takes no :argument", name)
	}
	rest, th, err := splitThreshold(s)
	if err != nil {
		return m, err
	}
	rest, p, err := splitParams(rest)
	if err != nil {
		return m, err
	}
	m.ID, m.Kind, m.Threshold = rest, kinds[rest], th
	for k, v := range p {
		m.Params[k] = v
	}
	switch {
	case m.Kind == "" || rest == "reply_not_matches":
		return m, fmt.Errorf("unknown or incomplete metric %q", rest)
	case boolean[rest] && th != nil:
		return m, fmt.Errorf("%s is pass/fail and takes no threshold", rest)
	}
	return m, nil
}

// ParseSpecs parses many specs, failing on the first bad one.
func ParseSpecs(ss []string) ([]MetricSpec, error) {
	out := make([]MetricSpec, 0, len(ss))
	for _, s := range ss {
		m, err := ParseSpec(s)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, nil
}

// gating reports whether the spec decides pass or fail.
func (m MetricSpec) gating() bool { return m.Threshold != nil || boolean[m.ID] }
