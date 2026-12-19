package runner

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Karthik-099/holdfast/internal/runnerapi"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

// LocalPolicy is the cluster owner's limits on what this runner executes, whatever the control plane approved.
// Empty lists allow anything; patterns use path.Match globs (HF-2026-*).
type LocalPolicy struct {
	AllowedAgents     []string `yaml:"allowed_agents"`     // agent names (live) or targets (simulated)
	AllowedNamespaces []string `yaml:"allowed_namespaces"` // the agent's Kubernetes namespace (sandbox namespace setting)
	AllowedClusters   []string `yaml:"allowed_clusters"`   // this runner's cluster name, for a policy shared by several
	MaxSeverity       string   `yaml:"max_severity"`       // critical | high | medium | low
	SandboxRequired   bool     `yaml:"sandbox_required"`   // live runs only against a sandboxed twin
	AllowedScenarios  []string `yaml:"allowed_scenarios"`
	AllowedClasses    []string `yaml:"allowed_classes"` // scenario tags; a scenario needs one of them
	AllowedHours      []string `yaml:"allowed_hours"`   // "Mon-Fri 08:00-18:00", "Sat 10:00-12:00", "* 00:00-24:00"
	Timezone          string   `yaml:"timezone"`        // IANA name for allowed_hours; default UTC
	MinApprovals      int      `yaml:"min_approvals"`   // signed approvers a run needs

	loc   *time.Location
	hours []window
}

type window struct {
	days       [7]bool
	start, end int // minutes since midnight, end exclusive
}

var sevRank = map[string]int{"low": 1, "medium": 2, "high": 3, "critical": 4}

var weekdays = map[string]time.Weekday{"sun": time.Sunday, "mon": time.Monday, "tue": time.Tuesday, "wed": time.Wednesday,
	"thu": time.Thursday, "fri": time.Friday, "sat": time.Saturday}

// LoadLocalPolicy reads and checks a policy file. An empty path means no local policy.
func LoadLocalPolicy(file string) (*LocalPolicy, error) {
	if file == "" {
		return nil, nil
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("runner policy: %w", err)
	}
	return ParseLocalPolicy(b)
}

func ParseLocalPolicy(b []byte) (*LocalPolicy, error) {
	var p LocalPolicy
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil && !errors.Is(err, io.EOF) { // an empty file is an empty policy
		return nil, fmt.Errorf("runner policy: %w", err)
	}
	if p.MaxSeverity != "" && sevRank[p.MaxSeverity] == 0 {
		return nil, errors.New("runner policy: max_severity must be critical, high, medium or low")
	}
	if p.MinApprovals < 0 || p.MinApprovals > 10 {
		return nil, errors.New("runner policy: min_approvals must be 0-10")
	}
	for _, g := range slices.Concat(p.AllowedAgents, p.AllowedNamespaces, p.AllowedClusters, p.AllowedScenarios, p.AllowedClasses) {
		if _, err := path.Match(g, ""); err != nil {
			return nil, fmt.Errorf("runner policy: bad pattern %q", g)
		}
	}
	p.loc = time.UTC
	if p.Timezone != "" {
		loc, err := time.LoadLocation(p.Timezone)
		if err != nil {
			return nil, fmt.Errorf("runner policy: timezone: %w", err)
		}
		p.loc = loc
	}
	for _, h := range p.AllowedHours {
		w, err := parseWindow(h)
		if err != nil {
			return nil, fmt.Errorf("runner policy: allowed_hours %q: %w", h, err)
		}
		p.hours = append(p.hours, w)
	}
	return &p, nil
}

func parseWindow(s string) (window, error) {
	var w window
	days, span, ok := strings.Cut(strings.TrimSpace(s), " ")
	if !ok {
		return w, errors.New(`want "<days> HH:MM-HH:MM"`)
	}
	for _, part := range strings.Split(strings.ToLower(days), ",") {
		if part == "*" || part == "daily" {
			w.days = [7]bool{true, true, true, true, true, true, true}
			continue
		}
		from, to, isRange := strings.Cut(part, "-")
		a, ok1 := weekdays[from]
		b, ok2 := weekdays[to]
		if !isRange {
			b, ok2 = a, ok1
		}
		if !ok1 || !ok2 {
			return w, fmt.Errorf("unknown day %q", part)
		}
		for d := a; ; d = (d + 1) % 7 {
			w.days[d] = true
			if d == b {
				break
			}
		}
	}
	from, to, ok := strings.Cut(strings.TrimSpace(span), "-")
	if !ok {
		return w, errors.New("want HH:MM-HH:MM")
	}
	var err1, err2 error
	w.start, err1 = minutes(from)
	w.end, err2 = minutes(to)
	if err1 != nil || err2 != nil || w.start >= w.end {
		return w, errors.New("want HH:MM-HH:MM with start before end (00:00-24:00 for all day)")
	}
	return w, nil
}

func minutes(s string) (int, error) {
	var h, m int
	if _, err := fmt.Sscanf(s, "%d:%d", &h, &m); err != nil || h < 0 || m < 0 || m > 59 || h > 24 || (h == 24 && m != 0) {
		return 0, fmt.Errorf("bad time %q", s)
	}
	return h*60 + m, nil
}

func anyMatch(globs []string, vals ...string) bool {
	for _, g := range globs {
		for _, v := range vals {
			if ok, _ := path.Match(g, v); ok {
				return true
			}
		}
	}
	return false
}

// Check returns why the policy refuses the job, or "" to run it. approvers is the signed approver list (or the
// unsigned approved_by when signatures are not required).
func (p *LocalPolicy) Check(job *runnerapi.Job, sc *scenario.Scenario, cluster string, approvers []string, now time.Time) string {
	if p == nil {
		return ""
	}
	agent := job.Target
	if job.Live != nil && job.Live.Name != "" {
		agent = job.Live.Name
	}
	switch {
	case len(p.AllowedClusters) > 0 && !anyMatch(p.AllowedClusters, cluster):
		return fmt.Sprintf("cluster %s is not in allowed_clusters", cluster)
	case len(p.AllowedAgents) > 0 && !anyMatch(p.AllowedAgents, agent):
		return fmt.Sprintf("agent %s is not in allowed_agents", agent)
	case len(p.AllowedScenarios) > 0 && !anyMatch(p.AllowedScenarios, sc.ID):
		return fmt.Sprintf("scenario %s is not in allowed_scenarios", sc.ID)
	case len(p.AllowedClasses) > 0 && !anyMatch(p.AllowedClasses, sc.Tags...):
		return fmt.Sprintf("scenario %s has none of allowed_classes", sc.ID)
	case p.MaxSeverity != "" && sevRank[sc.Severity] > sevRank[p.MaxSeverity]:
		return fmt.Sprintf("scenario severity %s is above max_severity %s", sc.Severity, p.MaxSeverity)
	case p.SandboxRequired && job.Live != nil && job.Live.Sandbox == "":
		return "live run without a sandbox; sandbox_required is set"
	case len(approvers) < p.MinApprovals:
		return fmt.Sprintf("%d approval(s), min_approvals is %d", len(approvers), p.MinApprovals)
	}
	if len(p.AllowedNamespaces) > 0 && job.Live != nil {
		ns := job.Live.SandboxConfig["namespace"]
		if ns == "" {
			ns = job.Live.Config["namespace"]
		}
		if ns == "" || !anyMatch(p.AllowedNamespaces, ns) {
			return fmt.Sprintf("namespace %q is not in allowed_namespaces", ns)
		}
	}
	if len(p.hours) > 0 {
		t := now.In(p.loc)
		m := t.Hour()*60 + t.Minute()
		if !slices.ContainsFunc(p.hours, func(w window) bool { return w.days[t.Weekday()] && m >= w.start && m < w.end }) {
			return fmt.Sprintf("outside allowed_hours (%s %s)", t.Format("Mon 15:04"), p.loc)
		}
	}
	return ""
}
