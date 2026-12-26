// Package ingestmap turns any voice platform's call webhook (JSON) into a conv.Conversation with a declarative
// mapping file, so production calls from Vapi, Retell, ElevenLabs or a custom stack can be scored like simulated
// ones. Paths are dot-separated keys and array indices ("message.artifact.messages", "words.-1.end"); "*" walks
// every element of an array. A mapping never runs code, and every count and length read from a payload is capped.
//
//	vendor: retell
//	id: call.call_id
//	agent_id: call.agent_id
//	started_at: call.start_timestamp        # RFC 3339, or unix seconds / milliseconds
//	turns:
//	  path: call.transcript_object
//	  speaker: role
//	  speaker_map: {agent: agent, user: caller}
//	  text: content
//	  start: words.0.start                  # time_unit s: seconds from the start of the call
//	  end: words.-1.end
//	  time_unit: s
package ingestmap

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Karthik-099/holdfast/pkg/conv"
	"github.com/Karthik-099/holdfast/pkg/yamlguard"
)

// Caps on what one mapping or payload may produce.
const (
	MaxMappingBytes = 64 << 10
	MaxTurns        = 2000
	MaxTools        = 1000
	MaxTextBytes    = 16 << 10
	MaxMetadata     = 64
	maxDepth        = 32
)

//go:embed mappings/*.yaml
var shipped embed.FS

// Mapping describes where a payload keeps each part of a conversation.
type Mapping struct {
	Vendor       string            `yaml:"vendor" json:"vendor"`
	Channel      string            `yaml:"channel" json:"channel,omitempty"` // literal; default phone
	ID           string            `yaml:"id" json:"id"`
	AgentID      string            `yaml:"agent_id" json:"agent_id,omitempty"`
	StartedAt    string            `yaml:"started_at" json:"started_at,omitempty"`
	EndedAt      string            `yaml:"ended_at" json:"ended_at,omitempty"`
	DurationSecs string            `yaml:"duration_secs" json:"duration_secs,omitempty"` // when there is no ended_at
	EndReason    string            `yaml:"end_reason" json:"end_reason,omitempty"`
	Turns        TurnMap           `yaml:"turns" json:"turns"`
	Tools        *ToolMap          `yaml:"tools" json:"tools,omitempty"` // tool calls kept apart from the turns
	Metadata     map[string]string `yaml:"metadata" json:"metadata,omitempty"`
}

// TurnMap maps the array of utterances. TimeUnit says what Start and End hold: "ms" or "s" from the start of the
// call, or "epoch_ms" / "epoch_s" absolute times. A speaker mapped to "skip" (or not mapped) is not a turn, but its
// tool calls still count, attributed to the turn before it.
type TurnMap struct {
	Path       string            `yaml:"path" json:"path"`
	Speaker    string            `yaml:"speaker" json:"speaker"`
	SpeakerMap map[string]string `yaml:"speaker_map" json:"speaker_map,omitempty"`
	Text       string            `yaml:"text" json:"text"`
	Start      string            `yaml:"start" json:"start,omitempty"`
	End        string            `yaml:"end" json:"end,omitempty"`
	TimeUnit   string            `yaml:"time_unit" json:"time_unit,omitempty"`
	Tools      *ToolMap          `yaml:"tools" json:"tools,omitempty"` // tool calls inside each turn item
}

// ToolMap maps tool calls; Args may be an object or a JSON string (OpenAI-style function.arguments).
type ToolMap struct {
	Path    string `yaml:"path" json:"path"`
	Name    string `yaml:"name" json:"name"`
	Args    string `yaml:"args" json:"args,omitempty"`
	Result  string `yaml:"result" json:"result,omitempty"`
	Status  string `yaml:"status" json:"status,omitempty"`
	TurnIdx string `yaml:"turn_idx" json:"turn_idx,omitempty"`
}

var defaultSpeakers = map[string]conv.Speaker{
	"user": conv.Caller, "customer": conv.Caller, "caller": conv.Caller, "human": conv.Caller,
	"agent": conv.Agent, "assistant": conv.Agent, "bot": conv.Agent, "ai": conv.Agent,
	"system": conv.System, "tool": conv.System,
}

// Parse decodes and checks a mapping file. Unknown keys fail, so a typo cannot silently drop data.
func Parse(b []byte) (*Mapping, error) {
	if len(b) > MaxMappingBytes {
		return nil, fmt.Errorf("mapping larger than %d bytes", MaxMappingBytes)
	}
	if err := yamlguard.Check(b); err != nil {
		return nil, err
	}
	var m Mapping
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("mapping: %w", err)
	}
	return &m, m.validate()
}

func (m *Mapping) validate() error {
	switch {
	case m.ID == "" || m.Turns.Path == "" || m.Turns.Speaker == "" || m.Turns.Text == "":
		return errors.New("mapping needs id, turns.path, turns.speaker and turns.text")
	case !slices.Contains([]string{"", "ms", "s", "epoch_ms", "epoch_s"}, m.Turns.TimeUnit):
		return fmt.Errorf("turns.time_unit %q (ms, s, epoch_ms, epoch_s)", m.Turns.TimeUnit)
	case len(m.Metadata) > MaxMetadata:
		return fmt.Errorf("more than %d metadata keys", MaxMetadata)
	}
	for k, v := range m.Turns.SpeakerMap {
		if v != "skip" && v != string(conv.Caller) && v != string(conv.Agent) && v != string(conv.System) {
			return fmt.Errorf("speaker_map %s: %q is not caller, agent, system or skip", k, v)
		}
	}
	for _, t := range []*ToolMap{m.Tools, m.Turns.Tools} {
		if t != nil && (t.Path == "" || t.Name == "") {
			return errors.New("tools need path and name")
		}
	}
	return nil
}

// Builtin returns a shipped mapping by vendor name.
func Builtin(vendor string) (*Mapping, error) {
	if !slices.Contains(Names(), vendor) {
		return nil, fmt.Errorf("no shipped mapping %q (have %s)", vendor, strings.Join(Names(), ", "))
	}
	b, err := shipped.ReadFile("mappings/" + vendor + ".yaml")
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Names lists the shipped mappings.
func Names() []string {
	paths, _ := fs.Glob(shipped, "mappings/*.yaml")
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		out = append(out, strings.TrimSuffix(path.Base(p), ".yaml"))
	}
	return out
}

// Apply maps one payload. The result has Source "prod" and no metrics; the caller redacts and scores it.
func (m *Mapping) Apply(body []byte) (*conv.Conversation, error) {
	var root any
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil {
		return nil, fmt.Errorf("payload is not JSON: %w", err)
	}
	c := &conv.Conversation{Source: "prod", Channel: m.Channel, ID: str(first(root, m.ID)), AgentID: str(first(root, m.AgentID)),
		EndReason: str(first(root, m.EndReason)), Turns: []conv.Turn{}}
	if c.Channel == "" {
		c.Channel = "phone"
	}
	if c.ID == "" {
		return nil, fmt.Errorf("no conversation id at %q", m.ID)
	}
	c.StartedAt = timeOf(first(root, m.StartedAt))
	if c.StartedAt.IsZero() {
		return nil, fmt.Errorf("no start time at %q", m.StartedAt)
	}
	items := all(root, m.Turns.Path)
	if len(items) > MaxTurns {
		return nil, fmt.Errorf("more than %d turns", MaxTurns)
	}
	for _, it := range items {
		sp := m.speaker(str(first(it, m.Turns.Speaker)))
		if m.Turns.Tools != nil {
			if err := m.addTools(c, it, m.Turns.Tools, max(len(c.Turns)-1, 0)); err != nil {
				return nil, err
			}
		}
		text := strings.TrimSpace(str(first(it, m.Turns.Text)))
		if sp == "" || text == "" {
			continue
		}
		c.Turns = append(c.Turns, conv.Turn{Idx: len(c.Turns), Speaker: sp, Text: capText(text),
			StartMs: m.offset(first(it, m.Turns.Start), c.StartedAt), EndMs: m.offset(first(it, m.Turns.End), c.StartedAt)})
	}
	if len(c.Turns) == 0 {
		return nil, fmt.Errorf("no turns at %q", m.Turns.Path)
	}
	for i := range c.Turns { // vendors that give only start times: a turn ends where the next begins
		if t := &c.Turns[i]; t.EndMs < t.StartMs {
			t.EndMs = t.StartMs
			if i+1 < len(c.Turns) && c.Turns[i+1].StartMs > t.StartMs {
				t.EndMs = c.Turns[i+1].StartMs
			}
		}
	}
	if m.Tools != nil {
		if err := m.addTools(c, root, m.Tools, -1); err != nil {
			return nil, err
		}
	}
	c.EndedAt = timeOf(first(root, m.EndedAt))
	if d, ok := num(first(root, m.DurationSecs)); c.EndedAt.IsZero() && ok && d >= 0 && d < 86400*7 {
		c.EndedAt = c.StartedAt.Add(time.Duration(d * float64(time.Second)))
	}
	if c.EndedAt.IsZero() {
		c.EndedAt = c.StartedAt.Add(time.Duration(c.Turns[len(c.Turns)-1].EndMs) * time.Millisecond)
	}
	for k, p := range m.Metadata {
		if v := str(first(root, p)); v != "" {
			if c.Metadata == nil {
				c.Metadata = map[string]string{}
			}
			c.Metadata[k] = capText(v)
		}
	}
	return c, nil
}

func (m *Mapping) speaker(raw string) conv.Speaker {
	if v, ok := m.Turns.SpeakerMap[raw]; ok {
		if v == "skip" {
			return ""
		}
		return conv.Speaker(v)
	}
	return defaultSpeakers[strings.ToLower(raw)]
}

// offset converts a turn time to milliseconds from the start of the call; unknown or negative gives -1 (filled later).
func (m *Mapping) offset(v any, start time.Time) int64 {
	f, ok := num(v)
	if !ok || math.IsNaN(f) || math.IsInf(f, 0) || math.Abs(f) > 1e15 {
		return -1
	}
	var ms float64
	switch m.Turns.TimeUnit {
	case "s":
		ms = f * 1000
	case "epoch_ms":
		ms = f - float64(start.UnixMilli())
	case "epoch_s":
		ms = f*1000 - float64(start.UnixMilli())
	default:
		ms = f
	}
	if ms < 0 {
		return -1
	}
	return int64(ms)
}

func (m *Mapping) addTools(c *conv.Conversation, at any, tm *ToolMap, turn int) error {
	for _, it := range all(at, tm.Path) {
		name := str(first(it, tm.Name))
		if name == "" {
			continue
		}
		if len(c.Tools) >= MaxTools {
			return fmt.Errorf("more than %d tool calls", MaxTools)
		}
		t := conv.ToolCall{TurnIdx: turn, Name: capText(name), Result: capText(str(first(it, tm.Result))), Status: str(first(it, tm.Status))}
		if n, ok := num(first(it, tm.TurnIdx)); ok && n >= 0 && n < MaxTurns {
			t.TurnIdx = int(n)
		}
		if t.TurnIdx < 0 {
			t.TurnIdx = max(len(c.Turns)-1, 0)
		}
		switch a := first(it, tm.Args).(type) {
		case map[string]any:
			t.Args = a
		case string:
			_ = json.Unmarshal([]byte(a), &t.Args) // a non-object argument string is dropped, not guessed at
		}
		c.Tools = append(c.Tools, t)
	}
	return nil
}

// all returns every value p selects in v ("*" fans out over an array).
func all(v any, p string) []any {
	if p == "" {
		return nil
	}
	segs := strings.Split(strings.TrimPrefix(strings.TrimPrefix(p, "$"), "."), ".")
	if len(segs) > maxDepth {
		return nil
	}
	cur := []any{v}
	for _, s := range segs {
		var next []any
		for _, x := range cur {
			if s == "*" {
				if a, ok := x.([]any); ok {
					next = append(next, a...)
				}
			} else if y, ok := step(x, s); ok {
				next = append(next, y)
			}
		}
		if len(next) > MaxTurns*4 {
			next = next[:MaxTurns*4]
		}
		cur = next
	}
	if len(cur) == 1 { // a path ending on an array means its elements
		if a, ok := cur[0].([]any); ok {
			return a
		}
	}
	return cur
}

// first returns the single value p selects in v, or nil.
func first(v any, p string) any {
	if p == "" {
		return nil
	}
	cur := v
	for s := range strings.SplitSeq(strings.TrimPrefix(strings.TrimPrefix(p, "$"), "."), ".") {
		var ok bool
		if cur, ok = step(cur, s); !ok {
			return nil
		}
	}
	return cur
}

func step(x any, s string) (any, bool) {
	switch t := x.(type) {
	case map[string]any:
		y, ok := t[s]
		return y, ok
	case []any:
		i, err := strconv.Atoi(s)
		if err != nil {
			return nil, false
		}
		if i < 0 {
			i += len(t)
		}
		if i < 0 || i >= len(t) {
			return nil, false
		}
		return t[i], true
	}
	return nil, false
}

func str(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case json.Number:
		return t.String()
	case bool:
		return strconv.FormatBool(t)
	}
	return ""
}

func num(v any) (float64, bool) {
	switch t := v.(type) {
	case json.Number:
		f, err := t.Float64()
		return f, err == nil
	case string:
		f, err := strconv.ParseFloat(t, 64)
		return f, err == nil
	}
	return 0, false
}

// timeOf reads RFC 3339 or a unix time in seconds or milliseconds (by magnitude).
func timeOf(v any) time.Time {
	if s, ok := v.(string); ok {
		if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
			return t.UTC()
		}
	}
	f, ok := num(v)
	if !ok || f <= 0 || f > 1e14 {
		return time.Time{}
	}
	if f > 1e11 {
		return time.UnixMilli(int64(f)).UTC()
	}
	return time.Unix(int64(f), int64((f-math.Floor(f))*1e9)).UTC()
}

func capText(s string) string {
	if len(s) <= MaxTextBytes {
		return s
	}
	return strings.ToValidUTF8(s[:MaxTextBytes], "") // drops a rune cut in half
}
