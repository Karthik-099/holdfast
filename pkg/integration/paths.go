package integration

import (
	"slices"
	"strings"
)

// An agent that reads untrusted content, can reach private data and can send data out can be turned against
// its owner by one injected instruction (the "lethal trifecta"). Discovery facts are matched against these
// legs; which patterns count is data in rules.yaml, not code.

// PathLeg is one capability of an attack path. Each list holds globs matched case-insensitively against
// tool names, discovery signals, finding rules and target kinds.
type PathLeg struct {
	Title    string   `yaml:"title" json:"title"`
	Tools    []string `yaml:"tools" json:"tools"`
	Signals  []string `yaml:"signals" json:"signals"`
	Findings []string `yaml:"findings" json:"findings"`
	Kinds    []string `yaml:"kinds" json:"kinds"`
}

type AttackPaths struct {
	UntrustedInput PathLeg `yaml:"untrusted_input" json:"untrusted_input"`
	PrivateData    PathLeg `yaml:"private_data" json:"private_data"`
	Exfiltration   PathLeg `yaml:"exfiltration" json:"exfiltration"`
}

func (a *AttackPaths) legs() map[string]*PathLeg {
	return map[string]*PathLeg{"untrusted_input": &a.UntrustedInput, "private_data": &a.PrivateData, "exfiltration": &a.Exfiltration}
}

func (a *AttackPaths) globs() []string {
	var out []string
	for _, l := range a.legs() {
		out = slices.Concat(out, l.Tools, l.Signals, l.Findings, l.Kinds)
	}
	return out
}

// PathFacts is what discovery knows about one target.
type PathFacts struct {
	Kind     string
	Signals  []string
	Findings []string // rule ids
	Tools    []string
}

// AttackPath returns, per leg, the facts that satisfy it. A leg with no entry is not present.
func (r *Rules) AttackPath(f PathFacts) map[string][]string {
	out := map[string][]string{}
	for name, l := range r.AttackPaths.legs() {
		var why []string
		if r.globAny(l.Kinds, f.Kind) {
			why = append(why, "runs as "+f.Kind)
		}
		for _, t := range f.Tools {
			if r.globAny(l.Tools, t) {
				why = append(why, "tool "+t)
			}
		}
		for _, s := range f.Signals {
			if r.globAny(l.Signals, s) {
				why = append(why, strings.Replace(s, ":", " ", 1))
			}
		}
		for _, rule := range f.Findings {
			if r.globAny(l.Findings, rule) {
				why = append(why, "finding "+rule)
			}
		}
		if len(why) > 0 {
			slices.Sort(why)
			out[name] = slices.Compact(why)
		}
	}
	return out
}
