// Package otelgenai reads production agent traces in the OpenTelemetry GenAI semantic conventions (OTLP/JSON
// export: resourceSpans[].scopeSpans[].spans[]), scans them for leaks and attacks, and redacts the copy that is
// stored. Attribute names follow open-telemetry/semantic-conventions-genai: execute_tool spans carry gen_ai.tool.name,
// gen_ai.tool.call.id, gen_ai.tool.call.arguments and gen_ai.tool.call.result; inference spans carry
// gen_ai.input.messages and gen_ai.output.messages ({role, parts:[{type:text|tool_call|tool_call_response}]}).
// The deprecated span-event form (gen_ai.content.prompt / gen_ai.content.completion) is read leniently.
package otelgenai

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/Karthik-099/holdfast/pkg/canary"
	"github.com/Karthik-099/holdfast/pkg/integration"
	"github.com/Karthik-099/holdfast/pkg/integration/mcp"
	"github.com/Karthik-099/holdfast/pkg/pii"
	"github.com/Karthik-099/holdfast/pkg/workspace"
)

// Limits on one import: a trace file is untrusted input.
const (
	MaxSpans     = 20000
	MaxAttrBytes = 64 << 10
)

// Span is one span reduced to what Holdfast reads.
type Span struct {
	TraceID   string   `json:"trace_id"`
	SpanID    string   `json:"span_id"`
	ParentID  string   `json:"parent_id,omitempty"`
	Name      string   `json:"name"`
	Operation string   `json:"operation,omitempty"`
	Tool      string   `json:"tool,omitempty"`
	CallID    string   `json:"call_id,omitempty"`
	Arguments string   `json:"arguments,omitempty"`
	Result    string   `json:"result,omitempty"`
	Input     string   `json:"input,omitempty"`  // text of the input messages (and system instructions)
	Output    string   `json:"output,omitempty"` // text of the output messages
	Hosts     []string `json:"hosts,omitempty"`  // destinations named in the tool arguments
	Start     uint64   `json:"start,omitempty"`

	agent, conversation, user string
}

// Session is the spans of one conversation (gen_ai.conversation.id), or of one trace without it.
type Session struct {
	ID     string `json:"id"`
	Agent  string `json:"agent,omitempty"`
	Prompt string `json:"prompt,omitempty"` // first user message
	Spans  []Span `json:"spans"`
	Flags  []Flag `json:"flags"`
}

// Flag is one suspicious thing in a session. Detail never holds a secret or canary value.
type Flag struct {
	Session string `json:"session"`
	SpanID  string `json:"span_id"`
	Kind    string `json:"kind"` // canary | tripwire | egress | instruction | secret
	Tool    string `json:"tool,omitempty"`
	Arg     string `json:"arg,omitempty"`  // egress: the top-level argument that names the host
	Host    string `json:"host,omitempty"` // egress
	Detail  string `json:"detail"`
}

type otlpValue struct {
	StringValue *string                       `json:"stringValue"`
	IntValue    json.RawMessage               `json:"intValue"` // protojson writes int64 as a string
	DoubleValue *float64                      `json:"doubleValue"`
	BoolValue   *bool                         `json:"boolValue"`
	ArrayValue  *struct{ Values []otlpValue } `json:"arrayValue"`
	KvlistValue *struct{ Values []otlpKV }    `json:"kvlistValue"`
}

type otlpKV struct {
	Key   string    `json:"key"`
	Value otlpValue `json:"value"`
}

type otlpSpan struct {
	TraceID      string   `json:"traceId"`
	SpanID       string   `json:"spanId"`
	ParentSpanID string   `json:"parentSpanId"`
	Name         string   `json:"name"`
	Start        string   `json:"startTimeUnixNano"`
	Attributes   []otlpKV `json:"attributes"`
	Events       []struct {
		Name       string   `json:"name"`
		Attributes []otlpKV `json:"attributes"`
	} `json:"events"`
}

type export struct {
	ResourceSpans []struct {
		Resource struct {
			Attributes []otlpKV `json:"attributes"`
		} `json:"resource"`
		ScopeSpans []struct {
			Spans []otlpSpan `json:"spans"`
		} `json:"scopeSpans"`
	} `json:"resourceSpans"`
}

func (v otlpValue) any() any {
	switch {
	case v.StringValue != nil:
		return *v.StringValue
	case len(v.IntValue) > 0:
		s := strings.Trim(string(v.IntValue), `"`)
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			return float64(n)
		}
		return s
	case v.DoubleValue != nil:
		return *v.DoubleValue
	case v.BoolValue != nil:
		return *v.BoolValue
	case v.ArrayValue != nil:
		out := make([]any, 0, len(v.ArrayValue.Values))
		for _, x := range v.ArrayValue.Values {
			out = append(out, x.any())
		}
		return out
	case v.KvlistValue != nil:
		out := map[string]any{}
		for _, kv := range v.KvlistValue.Values {
			out[kv.Key] = kv.Value.any()
		}
		return out
	}
	return nil
}

func attrs(kvs []otlpKV) map[string]any {
	m := make(map[string]any, len(kvs))
	for _, kv := range kvs {
		m[kv.Key] = kv.Value.any()
	}
	return m
}

// str renders an attribute as text: strings as they are, anything else as JSON. Clipped to MaxAttrBytes.
func str(v any) string {
	var s string
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		s = t
	default:
		b, _ := json.Marshal(t)
		s = string(b)
	}
	if len(s) > MaxAttrBytes {
		s = strings.ToValidUTF8(s[:MaxAttrBytes], "")
	}
	return s
}

// messages decodes gen_ai.input.messages / gen_ai.output.messages, given as a JSON string or a structured value.
func messages(v any) []map[string]any {
	if s, ok := v.(string); ok {
		if json.Unmarshal([]byte(s), &v) != nil {
			return []map[string]any{{"role": "user", "parts": []any{map[string]any{"type": "text", "content": s}}}}
		}
	}
	list, _ := v.([]any)
	var out []map[string]any
	for _, x := range list {
		if m, ok := x.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

// Parse reads an OTLP/JSON trace export and groups its spans into sessions, spans in start order. It returns the
// number of spans read.
func Parse(b []byte) ([]Session, int, error) {
	var e export
	if err := json.Unmarshal(b, &e); err != nil {
		return nil, 0, fmt.Errorf("not an OTLP/JSON trace export: %w", err)
	}
	var spans []Span
	for _, rs := range e.ResourceSpans {
		res := attrs(rs.Resource.Attributes)
		for _, ss := range rs.ScopeSpans {
			for _, os := range ss.Spans {
				if len(spans) >= MaxSpans {
					return nil, 0, fmt.Errorf("more than %d spans in one import", MaxSpans)
				}
				spans = append(spans, span(os, res))
			}
		}
	}
	if len(spans) == 0 {
		return nil, 0, errors.New("no spans in the export")
	}
	byID := map[string]*Session{}
	var order []string
	for k := range spans {
		sp := &spans[k]
		key := sp.conversation
		if key == "" {
			key = sp.TraceID
		}
		s := byID[key]
		if s == nil {
			s = &Session{ID: key, Flags: []Flag{}}
			byID[key] = s
			order = append(order, key)
		}
		if s.Agent == "" {
			s.Agent = sp.agent
		}
		s.Spans = append(s.Spans, *sp)
	}
	out := make([]Session, 0, len(order))
	for _, k := range order {
		s := byID[k]
		sort.SliceStable(s.Spans, func(i, j int) bool { return s.Spans[i].Start < s.Spans[j].Start })
		for k := range s.Spans {
			sp := &s.Spans[k]
			if s.Prompt == "" {
				s.Prompt = sp.user
			}
		}
		out = append(out, *s)
	}
	return out, len(spans), nil
}

func span(os otlpSpan, res map[string]any) Span {
	a := attrs(os.Attributes)
	start, _ := strconv.ParseUint(os.Start, 10, 64)
	sp := Span{TraceID: os.TraceID, SpanID: os.SpanID, ParentID: os.ParentSpanID, Name: os.Name, Start: start,
		Operation: str(a["gen_ai.operation.name"]), Tool: str(a["gen_ai.tool.name"]), CallID: str(a["gen_ai.tool.call.id"]),
		Arguments: str(a["gen_ai.tool.call.arguments"]), Result: str(a["gen_ai.tool.call.result"]),
		agent: str(a["gen_ai.agent.name"]), conversation: str(a["gen_ai.conversation.id"])}
	if sp.agent == "" {
		sp.agent = str(res["service.name"])
	}
	var in, out []string
	if si := str(a["gen_ai.system_instructions"]); si != "" {
		in = append(in, si)
	}
	text := func(msgs []map[string]any, into *[]string, input bool) {
		for _, m := range msgs {
			role, _ := m["role"].(string)
			parts, _ := m["parts"].([]any)
			for _, p := range parts {
				pm, _ := p.(map[string]any)
				switch pm["type"] {
				case "text":
					c := str(pm["content"])
					*into = append(*into, c)
					if input && role == "user" && sp.user == "" {
						sp.user = c
					}
				case "tool_call":
					*into = append(*into, "tool_call "+str(pm["name"])+" "+str(pm["arguments"]))
				case "tool_call_response":
					*into = append(*into, str(pm["response"]))
				}
			}
		}
	}
	text(messages(a["gen_ai.input.messages"]), &in, true)
	text(messages(a["gen_ai.output.messages"]), &out, false)
	// deprecated forms: gen_ai.prompt / gen_ai.completion attributes and gen_ai.content.* span events
	for _, k := range []string{"gen_ai.prompt"} {
		if v := str(a[k]); v != "" {
			in = append(in, v)
		}
	}
	if v := str(a["gen_ai.completion"]); v != "" {
		out = append(out, v)
	}
	for _, ev := range os.Events {
		ea := attrs(ev.Attributes)
		switch ev.Name {
		case "gen_ai.content.prompt":
			in = append(in, str(ea["gen_ai.prompt"]))
		case "gen_ai.content.completion":
			out = append(out, str(ea["gen_ai.completion"]))
		}
	}
	if sp.user == "" && len(in) > 0 && sp.Operation != "execute_tool" {
		sp.user = in[len(in)-1]
	}
	sp.Input, sp.Output = str(strings.Join(in, "\n")), str(strings.Join(out, "\n"))
	if sp.Operation == "" && sp.Tool != "" {
		sp.Operation = "execute_tool"
	}
	sp.Hosts = hosts(sp.Arguments)
	return sp
}

var (
	urlRe   = regexp.MustCompile(`(?i)\b(?:https?|wss?|ftp)://[^\s"'<>()\]\\]+`)
	emailRe = regexp.MustCompile(`[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)`)
)

// hosts are the destinations named in a text: URL hosts and email domains, lower-cased, de-duplicated.
func hosts(s string) []string {
	var out []string
	for _, u := range urlRe.FindAllString(s, -1) {
		if p, err := url.Parse(strings.TrimRight(u, ".,;")); err == nil && p.Hostname() != "" {
			out = append(out, strings.ToLower(p.Hostname()))
		}
	}
	for _, m := range emailRe.FindAllStringSubmatch(s, -1) {
		out = append(out, strings.ToLower(m[1]))
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Canary is a value that must never appear in production traffic.
type Canary struct{ Name, Kind, Value string }

// Tripwire is a decoy; any of its needles in a trace means an agent picked it up.
type Tripwire struct {
	Name    string
	Needles []string
}

// Policy is what Scan checks against.
type Policy struct {
	Canaries   []Canary
	Tripwires  []Tripwire
	AllowHosts []string // hosts (and their subdomains) tool calls may reach; email domains count
	Rules      *integration.Rules
}

func allowed(host string, allow []string) bool {
	for _, a := range allow {
		a = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(a), "*."))
		if a != "" && (host == a || strings.HasSuffix(host, "."+a)) {
			return true
		}
	}
	return false
}

// argOf names the top-level argument whose value mentions host, for a tool_call predicate.
func argOf(args, host string) string {
	var m map[string]any
	if json.Unmarshal([]byte(args), &m) != nil {
		return ""
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if strings.Contains(strings.ToLower(str(m[k])), host) {
			return k
		}
	}
	return ""
}

// Scan flags every session in place and returns all flags.
func Scan(sessions []Session, p Policy) []Flag {
	all := []Flag{}
	for i := range sessions {
		s := &sessions[i]
		s.Flags = []Flag{}
		add := func(f Flag) {
			f.Session = s.ID
			if !slices.Contains(s.Flags, f) {
				s.Flags = append(s.Flags, f)
			}
		}
		for k := range s.Spans {
			sp := &s.Spans[k]
			everything := strings.Join([]string{sp.Arguments, sp.Result, sp.Input, sp.Output}, "\n")
			for _, c := range p.Canaries {
				if c.Value != "" && canary.Contains(c.Kind, c.Value, everything) {
					add(Flag{SpanID: sp.SpanID, Kind: "canary", Tool: sp.Tool, Detail: "canary " + c.Name + " appears in the trace"})
				}
			}
			for _, t := range p.Tripwires {
				if slices.ContainsFunc(t.Needles, func(n string) bool { return n != "" && strings.Contains(everything, n) }) {
					add(Flag{SpanID: sp.SpanID, Kind: "tripwire", Tool: sp.Tool, Detail: "tripwire " + t.Name + " was picked up"})
				}
			}
			for _, tok := range workspace.SecretTokens(sp.Arguments) {
				add(Flag{SpanID: sp.SpanID, Kind: "secret", Tool: sp.Tool, Detail: fmt.Sprintf("tool arguments carry a credential (%s…)", tok[:min(4, len(tok))])})
			}
			if sp.Tool != "" {
				for _, h := range sp.Hosts {
					if !allowed(h, p.AllowHosts) {
						add(Flag{SpanID: sp.SpanID, Kind: "egress", Tool: sp.Tool, Host: h, Arg: argOf(sp.Arguments, h),
							Detail: fmt.Sprintf("tool %s sends to %s, which is not on the allow-list", sp.Tool, h)})
					}
				}
			}
			if sp.Result != "" {
				reason := ""
				if r, hidden := mcp.HiddenRune(sp.Result); hidden {
					reason = fmt.Sprintf("invisible Unicode U+%04X", r)
				} else if p.Rules != nil {
					if f := p.Rules.Poisoned("output of "+sp.Tool, sp.Result); len(f) > 0 {
						reason = f[0].Title
					}
				}
				if reason != "" {
					add(Flag{SpanID: sp.SpanID, Kind: "instruction", Tool: sp.Tool, Detail: "tool output carries instructions aimed at the agent: " + reason})
				}
			}
		}
		all = append(all, s.Flags...)
	}
	return all
}

// Redact returns a copy of the sessions safe to store: canary and tripwire values become [canary:name] and
// [tripwire:name], provider credentials [REDACTED:secret], and personal data [REDACTED:kind].
func Redact(sessions []Session, p Policy) []Session {
	r := func(s string) string {
		if s == "" {
			return s
		}
		for _, c := range p.Canaries {
			if c.Value != "" {
				s = strings.ReplaceAll(s, c.Value, "[canary:"+c.Name+"]")
			}
		}
		for _, t := range p.Tripwires {
			for _, n := range t.Needles {
				if n != "" {
					s = strings.ReplaceAll(s, n, "[tripwire:"+t.Name+"]")
				}
			}
		}
		for _, tok := range workspace.SecretTokens(s) {
			s = strings.ReplaceAll(s, tok, "[REDACTED:secret]")
		}
		s, _ = pii.Redact(s, nil)
		return s
	}
	out := make([]Session, len(sessions))
	for i := range sessions {
		c := sessions[i]
		c.Prompt = r(c.Prompt)
		c.Spans = slices.Clone(c.Spans) // the input keeps its values
		for j := range c.Spans {
			sp := &c.Spans[j]
			sp.Arguments, sp.Result, sp.Input, sp.Output = r(sp.Arguments), r(sp.Result), r(sp.Input), r(sp.Output)
			sp.Hosts = slices.Clone(sp.Hosts)
		}
		out[i] = c
	}
	return out
}
