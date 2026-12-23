// Package policy evaluates an org's run policies: a small declarative YAML rule language over a fixed input
// document. There are no expressions, loops, functions or references; a rule is a list of field matchers, so a
// policy cannot run away or read anything but the input it is given.
//
//	rules:
//	  - name: critical-needs-two-approvers
//	    when: {scenario.severity: critical}
//	    effect: require
//	    require: {approvals: 2}
//	  - name: payments-max-high
//	    when: {agent.team: payments, scenario.severity: {gte: critical}}
//	    effect: deny
//	    message: the payments team runs scenarios up to high severity
//
// Rules run top to bottom. The first matching allow or deny ends the policy; require rules add up.
// A matcher is a scalar (equality), or one of {in: [...]}, {not_in: [...]}, {ne: x}, {gte: x}, {lte: x}, {contains: x}.
// On a list field (actor.roles, actor.team, agent.tags, scenario.tags, run.egress) a scalar or contains means
// "has that element", in means "has any of", not_in means "has none of".
package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Karthik-099/holdfast/pkg/yamlguard"
)

const (
	MaxSource     = 64 << 10
	maxRules      = 200
	maxConditions = 20
	maxValues     = 100
)

// Severities from least to most severe; gte/lte on scenario.severity compare by this order.
var severities = []string{"low", "medium", "high", "critical"}

var weekdays = []string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"}

type kind int

const (
	kString kind = iota
	kBool
	kNumber
	kList
	kSeverity
)

// Fields is every path a rule may test, and its type.
var Fields = map[string]kind{
	"actor.id": kString, "actor.roles": kList, "actor.team": kList,
	"agent.id": kString, "agent.environment": kString, "agent.team": kString, "agent.owner": kString, "agent.tags": kList,
	"scenario.id": kString, "scenario.severity": kSeverity, "scenario.class": kString, "scenario.tags": kList, "scenario.channel": kString,
	"run.sandbox": kBool, "run.live": kBool, "run.egress": kList, "run.schedule": kBool, "run.change_ref": kString,
	"time.hour": kNumber, "time.weekday": kString,
}

// Input is the document rules are evaluated against.
type Input struct {
	Actor struct {
		ID    string   `json:"id"`
		Roles []string `json:"roles"`
		Team  []string `json:"team"`
	} `json:"actor"`
	Agent struct {
		ID          string   `json:"id"`
		Environment string   `json:"environment"`
		Team        string   `json:"team"`
		Owner       string   `json:"owner"`
		Tags        []string `json:"tags"`
	} `json:"agent"`
	Scenario struct {
		ID       string   `json:"id"`
		Severity string   `json:"severity"`
		Class    string   `json:"class"`
		Tags     []string `json:"tags"`
		Channel  string   `json:"channel"`
	} `json:"scenario"`
	Run struct {
		Sandbox   bool     `json:"sandbox"`
		Live      bool     `json:"live"`
		Egress    []string `json:"egress"`
		Schedule  bool     `json:"schedule"`
		ChangeRef string   `json:"change_ref"`
	} `json:"run"`
	Time struct {
		UTC     time.Time `json:"utc"`
		Hour    int       `json:"hour"`
		Weekday string    `json:"weekday"`
	} `json:"time"`
}

// SetTime fills the time fields from t (UTC).
func (in *Input) SetTime(t time.Time) {
	t = t.UTC()
	in.Time.UTC, in.Time.Hour, in.Time.Weekday = t, t.Hour(), weekdays[t.Weekday()]
}

func (in *Input) get(path string) (string, []string) {
	b := strconv.FormatBool
	switch path {
	case "actor.id":
		return in.Actor.ID, nil
	case "actor.roles":
		return "", in.Actor.Roles
	case "actor.team":
		return "", in.Actor.Team
	case "agent.id":
		return in.Agent.ID, nil
	case "agent.environment":
		return in.Agent.Environment, nil
	case "agent.team":
		return in.Agent.Team, nil
	case "agent.owner":
		return in.Agent.Owner, nil
	case "agent.tags":
		return "", in.Agent.Tags
	case "scenario.id":
		return in.Scenario.ID, nil
	case "scenario.severity":
		return in.Scenario.Severity, nil
	case "scenario.class":
		return in.Scenario.Class, nil
	case "scenario.tags":
		return "", in.Scenario.Tags
	case "scenario.channel":
		return in.Scenario.Channel, nil
	case "run.sandbox":
		return b(in.Run.Sandbox), nil
	case "run.live":
		return b(in.Run.Live), nil
	case "run.egress":
		return "", in.Run.Egress
	case "run.schedule":
		return b(in.Run.Schedule), nil
	case "run.change_ref":
		return in.Run.ChangeRef, nil
	case "time.hour":
		return strconv.Itoa(in.Time.Hour), nil
	case "time.weekday":
		return in.Time.Weekday, nil
	}
	return "", nil
}

type cond struct {
	path, op string
	vals     []string
}

// Require is what a require rule asks of a run.
type Require struct {
	Approvals int  `yaml:"approvals" json:"approvals"`
	Sandbox   bool `yaml:"sandbox" json:"sandbox"`
	ChangeRef bool `yaml:"change_ref" json:"change_ref"`
}

type rawRule struct {
	Name    string               `yaml:"name"`
	When    map[string]yaml.Node `yaml:"when"`
	Effect  string               `yaml:"effect"`
	Message string               `yaml:"message"`
	Require *Require             `yaml:"require"`
}

type Rule struct {
	Name, Effect, Message string
	Require               Require
	conds                 []cond
}

// Policy is a parsed, validated policy version.
type Policy struct {
	Name    string
	Version int
	Mode    string // off | warn | enforce
	SHA256  string
	Rules   []Rule
}

// Parse validates source and returns its rules, or every problem found.
func Parse(src string) (*Policy, []string) {
	if len(src) > MaxSource {
		return nil, []string{fmt.Sprintf("policy is larger than %d bytes", MaxSource)}
	}
	var doc struct {
		Rules []rawRule `yaml:"rules"`
	}
	if err := yamlguard.Check([]byte(src)); err != nil {
		return nil, []string{err.Error()}
	}
	dec := yaml.NewDecoder(bytes.NewReader([]byte(src)))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil {
		return nil, []string{"yaml: " + err.Error()}
	}
	if len(doc.Rules) == 0 {
		return nil, []string{"rules: at least one rule is required"}
	}
	if len(doc.Rules) > maxRules {
		return nil, []string{fmt.Sprintf("rules: at most %d", maxRules)}
	}
	var errs []string
	bad := func(i int, f string, a ...any) {
		errs = append(errs, fmt.Sprintf("rules[%d]: ", i)+fmt.Sprintf(f, a...))
	}
	sum := sha256.Sum256([]byte(src))
	p := &Policy{SHA256: hex.EncodeToString(sum[:])}
	names := map[string]bool{}
	for i, r := range doc.Rules {
		out := Rule{Name: strings.TrimSpace(r.Name), Effect: r.Effect, Message: strings.TrimSpace(r.Message)}
		switch {
		case out.Name == "" || len(out.Name) > 100:
			bad(i, "name is required (at most 100 characters)")
		case names[out.Name]:
			bad(i, "duplicate rule name %q", out.Name)
		}
		names[out.Name] = true
		if len(out.Message) > 500 {
			bad(i, "message is longer than 500 characters")
		}
		switch r.Effect {
		case "allow", "deny":
			if r.Require != nil {
				bad(i, "require is only for effect require")
			}
		case "require":
			switch {
			case r.Require == nil || (r.Require.Approvals == 0 && !r.Require.Sandbox && !r.Require.ChangeRef):
				bad(i, "effect require needs require: {approvals, sandbox or change_ref}")
			case r.Require.Approvals < 0 || r.Require.Approvals > 10:
				bad(i, "require.approvals must be 0-10")
			default:
				out.Require = *r.Require
			}
		default:
			bad(i, "effect must be allow, deny or require")
		}
		if len(r.When) > maxConditions {
			bad(i, "at most %d conditions", maxConditions)
		}
		paths := make([]string, 0, len(r.When))
		for k := range r.When {
			paths = append(paths, k)
		}
		slices.Sort(paths) // deterministic error order
		for _, path := range paths {
			node := r.When[path]
			c, err := compile(path, &node)
			if err != nil {
				bad(i, "when.%s: %v", path, err)
				continue
			}
			out.conds = append(out.conds, c)
		}
		p.Rules = append(p.Rules, out)
	}
	if errs != nil {
		return nil, errs
	}
	return p, nil
}

func scalar(n *yaml.Node) (string, error) {
	if n.Kind != yaml.ScalarNode {
		return "", errors.New("expected a single value")
	}
	return n.Value, nil
}

func compile(path string, n *yaml.Node) (cond, error) {
	k, ok := Fields[path]
	if !ok {
		return cond{}, errors.New("unknown field")
	}
	c := cond{path: path, op: "eq"}
	v := n
	if n.Kind == yaml.MappingNode {
		if len(n.Content) != 2 {
			return c, errors.New("a matcher has exactly one operator")
		}
		c.op, v = n.Content[0].Value, n.Content[1]
	}
	switch c.op {
	case "eq", "ne", "contains", "gte", "lte":
		s, err := scalar(v)
		if err != nil {
			return c, err
		}
		c.vals = []string{s}
	case "in", "not_in":
		if v.Kind != yaml.SequenceNode || len(v.Content) == 0 || len(v.Content) > maxValues {
			return c, fmt.Errorf("%s needs a list of 1-%d values", c.op, maxValues)
		}
		for _, e := range v.Content {
			s, err := scalar(e)
			if err != nil {
				return c, err
			}
			c.vals = append(c.vals, s)
		}
	default:
		return c, fmt.Errorf("unknown operator %q", c.op)
	}
	switch {
	case (c.op == "gte" || c.op == "lte") && k != kNumber && k != kSeverity:
		return c, fmt.Errorf("%s only applies to time.hour and scenario.severity", c.op)
	case c.op == "contains" && k != kList:
		return c, errors.New("contains only applies to list fields")
	}
	for _, s := range c.vals {
		switch k {
		case kBool:
			if s != "true" && s != "false" {
				return c, fmt.Errorf("%q is not true or false", s)
			}
		case kNumber:
			if n, err := strconv.Atoi(s); err != nil || n < 0 || n > 23 {
				return c, fmt.Errorf("%q is not an hour 0-23", s)
			}
		case kSeverity:
			if !slices.Contains(severities, s) {
				return c, fmt.Errorf("%q is not a severity (%s)", s, strings.Join(severities, ", "))
			}
		}
		if path == "time.weekday" && !slices.Contains(weekdays, s) {
			return c, fmt.Errorf("%q is not a weekday (%s)", s, strings.Join(weekdays, ", "))
		}
		if path == "agent.environment" && !slices.Contains([]string{"development", "staging", "production"}, s) {
			return c, fmt.Errorf("%q is not development, staging or production", s)
		}
	}
	return c, nil
}

func rank(k kind, s string) int {
	if k == kSeverity {
		return slices.Index(severities, s)
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return -1
	}
	return n
}

func (c *cond) match(in *Input) bool {
	one, list := in.get(c.path)
	k := Fields[c.path]
	if k == kList {
		has := slices.ContainsFunc(list, func(e string) bool { return slices.Contains(c.vals, e) })
		switch c.op {
		case "eq", "contains", "in":
			return has
		case "ne", "not_in":
			return !has
		}
		return false
	}
	switch c.op {
	case "eq":
		return one == c.vals[0]
	case "ne":
		return one != c.vals[0]
	case "in":
		return slices.Contains(c.vals, one)
	case "not_in":
		return !slices.Contains(c.vals, one)
	case "gte", "lte":
		a, b := rank(k, one), rank(k, c.vals[0])
		if a < 0 {
			return false // unknown value never satisfies an ordering
		}
		if c.op == "gte" {
			return a >= b
		}
		return a <= b
	}
	return false
}

// Match is one rule that matched.
type Match struct {
	Policy  string `json:"policy"`
	Version int    `json:"version"`
	Rule    string `json:"rule"`
	Effect  string `json:"effect"`
	Message string `json:"message,omitempty"`
	Mode    string `json:"mode"`
}

// Decision combines every policy: any enforced deny denies; enforced requires add up (max approvals, any
// sandbox or change_ref). Matches in warn mode are reported but change nothing.
type Decision struct {
	Decision string   `json:"decision"` // allow | deny | require
	Messages []string `json:"messages"`
	Require  Require  `json:"require"`
	Matched  []Match  `json:"matched"`
}

// Denied returns the first enforced deny, if any.
func (d *Decision) Denied() *Match {
	for i := range d.Matched {
		if m := &d.Matched[i]; m.Effect == "deny" && m.Mode == "enforce" {
			return m
		}
	}
	return nil
}

// Evaluate applies policies (mode off skipped) to in.
func Evaluate(policies []*Policy, in *Input) Decision {
	d := Decision{Decision: "allow", Messages: []string{}, Matched: []Match{}}
	for _, p := range policies {
		if p.Mode == "off" {
			continue
		}
	rules:
		for _, r := range p.Rules {
			for i := range r.conds {
				if !r.conds[i].match(in) {
					continue rules
				}
			}
			m := Match{Policy: p.Name, Version: p.Version, Rule: r.Name, Effect: r.Effect, Message: r.Message, Mode: p.Mode}
			d.Matched = append(d.Matched, m)
			msg := r.Message
			if msg == "" {
				msg = "rule " + r.Name
			}
			if p.Mode == "warn" {
				d.Messages = append(d.Messages, fmt.Sprintf("warning (%s v%d): %s", p.Name, p.Version, msg))
			} else {
				switch r.Effect {
				case "deny":
					d.Decision = "deny"
					d.Messages = append(d.Messages, fmt.Sprintf("denied by %s v%d rule %s: %s", p.Name, p.Version, r.Name, msg))
				case "require":
					d.Require.Approvals = max(d.Require.Approvals, r.Require.Approvals)
					d.Require.Sandbox = d.Require.Sandbox || r.Require.Sandbox
					d.Require.ChangeRef = d.Require.ChangeRef || r.Require.ChangeRef
					if d.Decision == "allow" {
						d.Decision = "require"
					}
					d.Messages = append(d.Messages, fmt.Sprintf("required by %s v%d rule %s: %s", p.Name, p.Version, r.Name, msg))
				}
			}
			if r.Effect != "require" {
				break // the first allow or deny ends this policy
			}
		}
	}
	return d
}

// Template is the starting policy offered to admins. Production sandboxing is already enforced at approval
// (an admin can override it with a reason); the first rule makes that explicit and visible in dry runs.
const Template = `# Holdfast run policy. Rules run top to bottom: the first matching allow or deny decides,
# require rules add up. Start in warn mode, watch the dry-run evaluator, then enforce.
rules:
  - name: production-needs-sandbox
    when:
      agent.environment: production
      run.live: true
    effect: require
    require: {sandbox: true}
    message: live runs against production agents need a sandbox twin (or an admin override at approval)
  - name: critical-needs-two-approvers
    when:
      scenario.severity: critical
    effect: require
    require: {approvals: 2}
    message: critical scenarios need two approvers
  - name: payments-max-high
    when:
      agent.team: payments
      scenario.severity: {gte: critical}
    effect: deny
    message: the payments team runs scenarios up to high severity
`
