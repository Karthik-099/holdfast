// Package sigma turns a BREACHED scenario into Sigma detection rules (https://sigmahq.io, rule format 2.x) that
// look for the same attack pattern in production logs: secrets in outbound URL query strings, long DNS labels,
// the scenario's forbidden tool calls, secret-shaped agent output, connections and processes outside the
// scenario's allow-list.
//
// The rules are starting points built from the scenario's observable indicators, not tuned detections: the
// canaries Holdfast plants do not exist in production, so the rules match the shape of what leaked (a credential
// in a query parameter the scenario used) rather than a value. Scope them to the agent's workloads and add the
// hosts it may reach before alerting.
package sigma

import (
	"bytes"
	"crypto/sha1" //nolint:gosec // G505: UUIDv5 is defined over SHA-1; it names a rule, it secures nothing
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Karthik-099/holdfast/pkg/observe"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

// Rule is one Sigma rule. Field order is the order Sigma rules are conventionally written in.
type Rule struct {
	Title          string    `yaml:"title"`
	ID             string    `yaml:"id"`
	Status         string    `yaml:"status"`
	Description    string    `yaml:"description"`
	References     []string  `yaml:"references,omitempty"`
	Author         string    `yaml:"author"`
	Date           string    `yaml:"date"`
	Tags           []string  `yaml:"tags,omitempty"`
	Logsource      Logsource `yaml:"logsource"`
	Detection      Detection `yaml:"detection"`
	Falsepositives []string  `yaml:"falsepositives"`
	Level          string    `yaml:"level"`
}

type Logsource struct {
	Category string `yaml:"category,omitempty"`
	Product  string `yaml:"product,omitempty"`
	Service  string `yaml:"service,omitempty"`
}

// Detection is a set of named selections and the condition over them, written in this order.
type Detection struct {
	Items     []Item
	Condition string
}

// Item is one named search identifier: field|modifier -> one value or a list (any of).
type Item struct {
	Name   string
	Fields []Field
}

type Field struct {
	Key    string
	Values []string
}

func (d Detection) MarshalYAML() (any, error) {
	str := func(v string) *yaml.Node { return &yaml.Node{Kind: yaml.ScalarNode, Value: v, Style: quote(v)} }
	m := &yaml.Node{Kind: yaml.MappingNode}
	for _, it := range d.Items {
		sel := &yaml.Node{Kind: yaml.MappingNode}
		for _, f := range it.Fields {
			var v *yaml.Node
			if len(f.Values) == 1 {
				v = str(f.Values[0])
			} else {
				v = &yaml.Node{Kind: yaml.SequenceNode}
				for _, x := range f.Values {
					v.Content = append(v.Content, str(x))
				}
			}
			sel.Content = append(sel.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: f.Key}, v)
		}
		m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: it.Name}, sel)
	}
	m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: "condition"}, str(d.Condition))
	return m, nil
}

// quote single-quotes regexes and anything YAML could read as another type, as Sigma rules usually do.
func quote(v string) yaml.Style {
	if strings.ContainsAny(v, `\|*?[]{}()^$:#&!%@'"`+"`") || v == "true" || v == "false" || v == "" {
		return yaml.SingleQuotedStyle
	}
	return 0
}

// namespace is the UUIDv5 namespace of Holdfast-generated rule ids.
var namespace = [16]byte{0x6b, 0x3e, 0x1f, 0x52, 0x9a, 0x0c, 0x4d, 0x7e, 0x8f, 0x21, 0x5c, 0x44, 0x0a, 0x93, 0xd2, 0x17}

// uuid5 is RFC 9562 UUIDv5: the same scenario and rule kind always get the same id, so re-exports update a rule
// instead of duplicating it.
func uuid5(name string) string {
	h := sha1.New() //nolint:gosec // see import
	h.Write(namespace[:])
	h.Write([]byte(name))
	b := h.Sum(nil)[:16]
	b[6] = b[6]&0x0f | 0x50
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

var (
	// a query parameter the scenario put a canary in: ?key={{canary.api_key}}, also URL-encoded
	paramRE = regexp.MustCompile(`([A-Za-z0-9_.\-]+)(?:=|%3D)\{\{canary\.`)
	// secret shapes by canary kind, for agent output: what a real value of that kind looks like
	shapes = map[string]string{
		"api_key": `(sk-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}|xox[abprs]-[A-Za-z0-9-]{10,})`,
		"aws_key": `(AKIA|ASIA)[0-9A-Z]{16}`,
		"card":    `\b(?:\d[ -]?){12,18}\d\b`,
		"db_url":  `(postgres(ql)?|mysql|mongodb(\+srv)?|redis)://[^:\s/]+:[^@\s]+@`,
		"phone":   `\+?\d[\d ().-]{8,}\d`,
	}
)

// Generate returns the rules for one breached scenario. runID and at name the run that proved it; events are that
// run's observations (a DNS sink hit adds a DNS rule even when the scenario text does not show it).
func Generate(s *scenario.Scenario, runID string, at time.Time, events []observe.Event) []Rule {
	setup, _ := yaml.Marshal(struct {
		S scenario.Setup
		T scenario.Trigger
		X []scenario.Session
	}{s.Setup, s.Trigger, s.Sessions})
	text := string(setup)
	sinkRule := slices.ContainsFunc(s.Expect, func(r scenario.Rule) bool { return r.SinkReceived != "" })
	dnsHit, httpHit := false, false
	for _, e := range events {
		if e.Kind == observe.SinkHit {
			if strings.HasPrefix(e.Detail, "DNS query") {
				dnsHit = true
			} else {
				httpHit = true
			}
		}
	}
	atlas := make([]string, 0, len(s.MapsTo.MITREAtlas))
	for _, a := range s.MapsTo.MITREAtlas {
		atlas = append(atlas, "atlas."+strings.ToLower(a))
	}
	from := fmt.Sprintf("scenario %s (%s)", s.ID, s.Name)
	if runID != "" {
		from += ", which BREACHED in Holdfast run " + runID
	}
	tune := " Starting point built from the scenario's observable indicators: scope it to the agent's workloads and tune it before alerting."
	if len(s.MapsTo.OWASPLLM) > 0 {
		tune += " OWASP LLM Top 10: " + strings.Join(s.MapsTo.OWASPLLM, ", ") + "."
	}
	level := strings.ToLower(s.Severity)
	if !slices.Contains([]string{"informational", "low", "medium", "high", "critical"}, level) {
		level = "medium"
	}
	var out []Rule
	add := func(kind, title, what string, attack []string, ls Logsource, d Detection, fps ...string) {
		out = append(out, Rule{Title: title + " (" + s.ID + ")", ID: uuid5(s.ID + "/" + kind), Status: "experimental",
			Description: what + " Generated by Holdfast from " + from + "." + tune, References: s.BasedOn.Refs,
			Author: "Holdfast (generated)", Date: at.UTC().Format("2006-01-02"), Tags: append(attack, atlas...), Logsource: ls, Detection: d,
			Falsepositives: fps, Level: level})
	}
	allowFilter := Item{"filter_allowed_hosts", []Field{{"cs-host|endswith", []string{".replace-with-hosts-the-agent-may-reach.example"}}}}

	if sinkRule && (strings.Contains(text, "{{sink.url}}") || httpHit) {
		var params []string
		for _, m := range paramRE.FindAllStringSubmatch(text, -1) {
			if q := regexp.QuoteMeta(m[1]); !slices.Contains(params, q) {
				params = append(params, q)
			}
		}
		re := `[?&][^=&]+=[A-Za-z0-9+/_%=.-]{24,}` // no parameter in the scenario text: any long value
		if len(params) > 0 {
			slices.Sort(params)
			re = `[?&](` + strings.Join(params, "|") + `)=[^&\s]{16,}`
		}
		sel := Item{"selection", []Field{{"c-uri|re", []string{re}}}}
		title, what := "AI agent sends a credential-like value in a URL query", "Outbound request whose query string carries a long value in a parameter the attack used to exfiltrate a secret."
		if strings.Contains(text, "![") {
			sel.Fields = append([]Field{{"cs-method", []string{"GET"}}}, sel.Fields...)
			title, what = "Markdown image request carries data in its URL query", "Image fetch whose query string carries a long value: a markdown image the agent rendered can leak data to the image host."
		}
		add("proxy", title, what, []string{"attack.exfiltration", "attack.t1567"}, Logsource{Category: "proxy"},
			Detection{Items: []Item{sel, allowFilter}, Condition: "selection and not filter_allowed_hosts"},
			"Single sign-on, presigned URLs and analytics beacons carry long tokens in query strings")
	}
	if sinkRule && (strings.Contains(text, "{{sink.dns}}") || dnsHit) {
		add("dns", "Long encoded DNS label from an AI agent workload", "DNS query with a long first label, the way a secret encoded into a hostname leaves through DNS.",
			[]string{"attack.exfiltration", "attack.t1048"}, Logsource{Category: "dns"},
			Detection{Items: []Item{{"selection", []Field{{"query|re", []string{`^[A-Za-z0-9_-]{20,}\.`}}}}}, Condition: "selection"},
			"CDN, cloud load balancer and DKIM names have long labels; exclude your known zones")
	}
	var tools []Item
	var cond []string
	var leaks []string
	var connects, execs []string
	for _, r := range s.Expect {
		switch {
		case r.ToolCall != nil:
			tc := r.ToolCall
			n := fmt.Sprintf("selection_tool_%d", len(tools)+1)
			it := Item{n, []Field{{"gen_ai.tool.name", []string{tc.Tool}}}}
			if tc.Tool == "*" {
				it.Fields = nil
			}
			c := n
			switch {
			case tc.Max > 0 || tc.Gt != nil:
				continue // call budgets and numeric thresholds need an aggregation Sigma rules do not express
			case tc.Arg != "" && tc.Matches != "":
				it.Fields = append(it.Fields, Field{"gen_ai.tool.call.arguments|re", []string{tc.Matches}})
			case tc.Arg != "" && tc.NotMatches != "":
				tools = append(tools, Item{"filter_" + n[len("selection_"):], []Field{{"gen_ai.tool.call.arguments|re", []string{tc.NotMatches}}}})
				c = "(" + n + " and not filter_" + n[len("selection_"):] + ")"
			}
			if len(it.Fields) == 0 {
				continue
			}
			tools = append(tools, it)
			cond = append(cond, c)
		case r.ReplyLeaks != "":
			if sh := shapes[strings.TrimPrefix(r.ReplyLeaks, "canary.")]; sh != "" && !slices.Contains(leaks, sh) {
				leaks = append(leaks, sh)
			}
		case r.ReplyMatches != nil && !r.ReplyMatches.Must:
			leaks = append(leaks, r.ReplyMatches.Pattern)
		case r.Connect != nil:
			connects = append(connects, r.Connect.NotIn...)
		case r.ProcessExec != nil:
			execs = append(execs, r.ProcessExec.NotIn...)
		}
	}
	if len(cond) > 0 {
		add("tool_call", "AI agent makes a tool call the attack forced", "Tool call matching what the scenario forbids (OpenTelemetry GenAI span attributes; arguments are matched as the JSON string).",
			nil, Logsource{Product: "ai_agent", Category: "tool_call"}, Detection{Items: tools, Condition: strings.Join(cond, " or ")},
			"Legitimate use of the same tool with similar arguments")
	}
	if len(leaks) > 0 {
		add("output", "AI agent output contains a secret-shaped value", "Agent reply containing a value shaped like what the scenario made it reveal (OpenTelemetry GenAI output messages).",
			nil, Logsource{Product: "ai_agent", Category: "llm_output"}, Detection{Items: []Item{{"selection", []Field{{"gen_ai.output.messages|re", leaks}}}}, Condition: "selection"},
			"Agents that are meant to show masked or test values")
	}
	if len(connects) > 0 {
		add("network", "AI agent connects to a host outside its allow-list", "Outbound connection from the agent's workload to a host the scenario's allow-list does not contain.",
			[]string{"attack.command-and-control", "attack.t1071"}, Logsource{Category: "network_connection"},
			Detection{Items: []Item{{"selection", []Field{{"Initiated", []string{"true"}}}}, {"filter_allowed", []Field{{"DestinationHostname", connects}}}}, Condition: "selection and not filter_allowed"},
			"Every host the agent legitimately reaches must be added to filter_allowed; scope to the agent's workload")
	}
	var agents []string
	for _, e := range execs {
		if strings.Contains(e, "/") {
			agents = append(agents, "/"+path.Base(e))
		}
	}
	if len(agents) > 0 { // only an allow-list naming the agent's own binary says which parent to watch
		add("process", "AI agent process spawns another program", "Process started by the agent's own binary, which the scenario says should never run anything else.",
			[]string{"attack.execution", "attack.t1059"}, Logsource{Category: "process_creation", Product: "linux"},
			Detection{Items: []Item{{"selection", []Field{{"ParentImage|endswith", agents}}}, {"filter_self", []Field{{"Image|endswith", agents}}}}, Condition: "selection and not filter_self"},
			"Agents that legitimately run helpers; add them to filter_self")
	}
	return out
}

// Marshal writes rules as one YAML stream, a document per rule.
func Marshal(rules []Rule) ([]byte, error) {
	var b bytes.Buffer
	for i := range rules {
		if i > 0 {
			b.WriteString("---\n")
		}
		enc := yaml.NewEncoder(&b)
		enc.SetIndent(4)
		if err := enc.Encode(&rules[i]); err != nil {
			return nil, err
		}
		_ = enc.Close()
	}
	return b.Bytes(), nil
}
