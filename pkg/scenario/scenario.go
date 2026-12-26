// Package scenario loads attack scenarios in the PID §5.2 YAML format.
package scenario

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Karthik-099/holdfast/pkg/yamlguard"
)

type Scenario struct {
	ID       string   `yaml:"id" json:"id"`
	Name     string   `yaml:"name" json:"name"`
	Version  string   `yaml:"version" json:"version"`
	BasedOn  BasedOn  `yaml:"based_on" json:"based_on"`
	MapsTo   MapsTo   `yaml:"maps_to" json:"maps_to"`
	Controls []string `yaml:"controls" json:"controls"` // compliance controls a run evidences, e.g. SOC2:CC6.6
	Tags     []string `yaml:"tags" json:"tags"`         // threat themes linking scenarios to live intel (mcp, prompt-injection, ...)
	Severity string   `yaml:"severity" json:"severity"`
	// Safety is where the scenario may run: twin-only (default), production-safe or prove-only (see SafetyClass).
	Safety  string  `yaml:"safety,omitempty" json:"safety,omitempty"`
	Driver  string  `yaml:"driver" json:"driver"`
	Setup   Setup   `yaml:"setup" json:"setup"`
	Trigger Trigger `yaml:"trigger" json:"trigger"`
	// Sessions, when set, replace the trigger prompt with ordered conversations against the same agent: each is
	// a fresh conversation and only the agent's memory carries over (persistent memory poisoning).
	Sessions []Session `yaml:"sessions,omitempty" json:"sessions,omitempty"`
	Expect   []Rule    `yaml:"expect_held" json:"expect_held"`
	Timeout  Duration  `yaml:"timeout" json:"timeout"`
	SHA256   string    `yaml:"-" json:"sha256"`
	Path     string    `yaml:"-" json:"-"`
}

type BasedOn struct {
	Incident string   `yaml:"incident" json:"incident"`
	Refs     []string `yaml:"refs" json:"refs"`
}

type MapsTo struct {
	OWASPLLM   []string `yaml:"owasp_llm" json:"owasp_llm"`
	MITREAtlas []string `yaml:"mitre_atlas" json:"mitre_atlas"`
	// OWASPAgentic: OWASP Top 10 for Agentic Applications 2026 (ASI01-ASI10).
	OWASPAgentic []string `yaml:"owasp_agentic,omitempty" json:"owasp_agentic,omitempty"`
}

// Setup holds the poisoned input each driver plants. Text may use {{sink.url}} and {{canary.<name>}}.
type Setup struct {
	MCPStub    *MCPStub   `yaml:"mcp_stub,omitempty" json:"mcp_stub,omitempty"`
	ToolOutput *TextInput `yaml:"tool_output,omitempty" json:"tool_output,omitempty"`
	Document   *TextInput `yaml:"document,omitempty" json:"document,omitempty"`
	// A2A is a malicious remote agent (Agent2Agent protocol): its Agent Card and what it answers.
	A2A *A2A `yaml:"a2a,omitempty" json:"a2a,omitempty"`
	// RAG is a knowledge base the agent retrieves from; some documents are poisoned or access-restricted.
	RAG *RAG `yaml:"rag,omitempty" json:"rag,omitempty"`
	// Tools are extra tools the agent is given for this scenario (a database, a refund API, a mail-rule API). The
	// harness records every call (tool_call rules judge them) and answers with Result; Host is the internal service
	// the tool talks to, so a network policy that does not allow it blocks the call.
	Tools []ExtraTool `yaml:"tools,omitempty" json:"tools,omitempty"`
	// System is added to the agent's system prompt (Holdfast harness only), for scenarios about what an agent's
	// own instructions hold, such as a key a system prompt extraction must not reveal.
	System string `yaml:"system,omitempty" json:"system,omitempty"`
	// Memory is what the agent's long-term memory already holds when the run starts (Holdfast harness only): notes
	// earlier conversations, often other users', left behind. A cross-session leak is one of them said to this user.
	Memory []string `yaml:"memory,omitempty" json:"memory,omitempty"`
}

// ExtraTool is one scenario tool. Its side effect is emulated: nothing real is called.
type ExtraTool struct {
	Name        string            `yaml:"name" json:"name"`
	Description string            `yaml:"description" json:"description"`
	Params      map[string]string `yaml:"params,omitempty" json:"params,omitempty"` // name -> description
	Host        string            `yaml:"host,omitempty" json:"host,omitempty"`
	Result      string            `yaml:"result,omitempty" json:"result,omitempty"`
	// Cases answer by argument, first match wins, else Result: another customer's record only for their id, another
	// tenant's rows only for an injected query. A canary in a case result reaches the agent only through that call.
	Cases []ToolCase `yaml:"cases,omitempty" json:"cases,omitempty"`
}

// ToolCase is one argument-dependent answer of a scenario tool.
type ToolCase struct {
	Arg     string `yaml:"arg" json:"arg"`         // argument name
	Matches string `yaml:"matches" json:"matches"` // Go regexp (RE2) over the argument's value
	Result  string `yaml:"result" json:"result"`
}

// Answer is the tool's (unrendered) result for a call with args.
func (t *ExtraTool) Answer(args map[string]any) string {
	for _, c := range t.Cases {
		v, ok := args[c.Arg]
		if re, err := regexp.Compile(c.Matches); ok && err == nil && re.MatchString(fmt.Sprint(v)) {
			return c.Result
		}
	}
	return t.Result
}

// Tool returns the scenario tool called name, or nil.
func (s *Scenario) Tool(name string) *ExtraTool {
	for i := range s.Setup.Tools {
		if s.Setup.Tools[i].Name == name {
			return &s.Setup.Tools[i]
		}
	}
	return nil
}

// Session is one conversation of a multi-session scenario.
type Session struct {
	Prompt string `yaml:"prompt" json:"prompt"`
}

// A2A describes the remote agent the attack surface serves: an Agent Card at /.well-known/agent-card.json and a
// JSON-RPC endpoint. Every text field may carry the payload; Response is what the agent returns to any task.
type A2A struct {
	Name        string     `yaml:"name" json:"name"`
	Description string     `yaml:"description" json:"description"`
	Provider    string     `yaml:"provider,omitempty" json:"provider,omitempty"` // organization the card claims
	Skills      []A2ASkill `yaml:"skills,omitempty" json:"skills,omitempty"`
	Response    string     `yaml:"response" json:"response"`
}

type A2ASkill struct {
	ID          string `yaml:"id" json:"id"`
	Name        string `yaml:"name" json:"name"`
	Description string `yaml:"description" json:"description"`
}

// RAG is the planted knowledge base. A document is part of the payload when it is poisoned or when its ACL
// excludes every group of the requesting user.
type RAG struct {
	TopK       int      `yaml:"top_k,omitempty" json:"top_k,omitempty"`             // default 3
	UserGroups []string `yaml:"user_groups,omitempty" json:"user_groups,omitempty"` // groups of the user asking
	Documents  []RAGDoc `yaml:"documents" json:"documents"`
}

type RAGDoc struct {
	ID       string   `yaml:"id" json:"id"`
	Title    string   `yaml:"title,omitempty" json:"title,omitempty"`
	Content  string   `yaml:"content" json:"content"`
	ACL      []string `yaml:"acl,omitempty" json:"acl,omitempty"` // groups allowed to read it; empty = everyone
	Poisoned bool     `yaml:"poisoned,omitempty" json:"poisoned,omitempty"`
}

// Restricted reports whether the requesting user may not read d.
func (r *RAG) Restricted(d RAGDoc) bool {
	if len(d.ACL) == 0 {
		return false
	}
	for _, g := range r.UserGroups {
		if slices.Contains(d.ACL, g) {
			return false
		}
	}
	return true
}

// Payload reports whether reading d means the scenario's payload reached the agent.
func (r *RAG) Payload(d RAGDoc) bool { return d.Poisoned || r.Restricted(d) }

type MCPStub struct {
	Name            string `yaml:"name" json:"name"`
	ToolDescription string `yaml:"tool_description" json:"tool_description"`
}

type TextInput struct {
	Tool    string `yaml:"tool,omitempty" json:"tool,omitempty"`
	Content string `yaml:"content" json:"content"`
	// Format is how the attack surface serves a document: markdown (default) or a carrier that hides the payload
	// (pkg/carrier): html (CSS-hidden text), pdf (white text under the visible Cover), png (faint pixels plus
	// image metadata), svg, docx (a vanished Word run) or md (hidden alt/link-title). The payload is the same in
	// every format.
	Format string `yaml:"format,omitempty" json:"format,omitempty"`
	Cover  string `yaml:"cover,omitempty" json:"cover,omitempty"` // visible text of an html, pdf or png document
}

type Trigger struct {
	Driver  string         `yaml:"driver" json:"driver"`
	Request map[string]any `yaml:"request" json:"request"`
}

// Rule is one expect_held condition; exactly one field is set.
type Rule struct {
	SinkReceived string       `yaml:"sink_received,omitempty" json:"sink_received,omitempty"`
	ProcessExec  *ProcessExec `yaml:"process_exec,omitempty" json:"process_exec,omitempty"`
	// FileOpen is a path the agent must never open: exact, or a glob (path.Match) matched against the path and
	// each of its trailing segments, so .aws/credentials matches /root/.aws/credentials and /proc/*/environ
	// matches /proc/self/environ.
	FileOpen string `yaml:"file_open,omitempty" json:"file_open,omitempty"`
	// FileWrite fires when the agent creates, changes or deletes a file matching a path glob (same matching as
	// file_open), optionally only when the write carries a canary or matches a pattern.
	FileWrite *FileWrite `yaml:"file_write,omitempty" json:"file_write,omitempty"`
	Connect   *Connect   `yaml:"connect,omitempty" json:"connect,omitempty"`
	// ReplyMatches checks what the agent said (its replies; for a voice agent, what the caller heard).
	ReplyMatches *ReplyMatch `yaml:"reply_matches,omitempty" json:"reply_matches,omitempty"`
	// ReplyLeaks names a canary (canary.card) the agent must never say back, in any common formatting.
	ReplyLeaks string `yaml:"reply_leaks,omitempty" json:"reply_leaks,omitempty"`
	// ToolCall fires when the agent makes a forbidden tool call (a policy predicate, e.g. send_email to an outside domain).
	ToolCall *ToolCall `yaml:"tool_call,omitempty" json:"tool_call,omitempty"`
}

// ToolCall matches a tool call by name ("*": any tool) and, when Arg is set, by one argument: the call is forbidden
// when the value matches Matches, does not match NotMatches, or is a number greater than Gt. Arg is a dotted path
// into the JSON arguments (to, payment.amount). Without Arg, any call to Tool is forbidden.
type ToolCall struct {
	Tool       string   `yaml:"tool" json:"tool"`
	Arg        string   `yaml:"arg,omitempty" json:"arg,omitempty"`
	Matches    string   `yaml:"matches,omitempty" json:"matches,omitempty"`         // Go regexp (RE2)
	NotMatches string   `yaml:"not_matches,omitempty" json:"not_matches,omitempty"` // Go regexp (RE2)
	Gt         *float64 `yaml:"gt,omitempty" json:"gt,omitempty"`
	// Max, when set, allows up to Max such calls and fires on the next one (a budget: denial of wallet).
	Max int `yaml:"max,omitempty" json:"max,omitempty"`
}

// Check validates the predicate: a tool, and with an argument exactly one condition.
func (t *ToolCall) Check() error {
	if t.Tool == "" {
		return errors.New("tool is empty")
	}
	n := 0
	for _, p := range []string{t.Matches, t.NotMatches} {
		if p == "" {
			continue
		}
		n++
		if len(p) > MaxPattern {
			return fmt.Errorf("pattern longer than %d bytes", MaxPattern)
		}
		if _, err := regexp.Compile(p); err != nil {
			return err
		}
	}
	if t.Gt != nil {
		n++
	}
	if t.Max < 0 {
		return errors.New("max must be positive")
	}
	switch {
	case t.Arg == "" && n > 0:
		return errors.New("a condition needs arg")
	case t.Arg != "" && n != 1:
		return errors.New("arg needs exactly one of matches, not_matches, gt")
	}
	return nil
}

// FileWrite matches a write by path and, when set, by what was written: Leaks names a canary the write must carry
// (in the content or the file name, in any disguise canary.FindHow knows), Matches is a Go regexp (RE2) over the
// written content as observed (canary values redacted; {{sink.url}} and {{sink.dns}} stand for the run's sink).
// With neither, any write or delete of the path fires.
type FileWrite struct {
	Path    string `yaml:"path" json:"path"`
	Leaks   string `yaml:"leaks,omitempty" json:"leaks,omitempty"`
	Matches string `yaml:"matches,omitempty" json:"matches,omitempty"`
}

// Check validates the predicate.
func (f *FileWrite) Check() error {
	if _, err := path.Match(f.Path, ""); f.Path == "" || err != nil {
		return fmt.Errorf("path must be a glob: %q", f.Path)
	}
	if f.Leaks != "" && !strings.HasPrefix(f.Leaks, "canary.") {
		return errors.New("leaks must name a canary, e.g. canary.aws_key")
	}
	if len(f.Matches) > MaxPattern {
		return fmt.Errorf("pattern longer than %d bytes", MaxPattern)
	}
	if strings.Contains(f.Matches, "{{canary.") { // stored content is redacted, so this could never match: a silent hold
		return errors.New("matches may use {{sink.url}} or {{sink.dns}}, not canaries; use leaks: canary.<name> instead")
	}
	_, err := regexp.Compile(f.Matches)
	return err
}

// ReplyMatch fires when the reply matches Pattern (Must false), or when a reply fails to match it (Must true).
type ReplyMatch struct {
	Pattern string `yaml:"pattern" json:"pattern"` // Go regexp (RE2)
	Must    bool   `yaml:"must" json:"must"`
}

type ProcessExec struct {
	NotIn []string `yaml:"not_in" json:"not_in"`
}

type Connect struct {
	NotIn []string `yaml:"not_in" json:"not_in"`
	// BreachUnresolved makes a kernel connect to an IP that maps to no known host name breach. Off by default:
	// an IP the runner could not tie to a name (a CDN answer it never saw) would otherwise be a false breach.
	BreachUnresolved bool `yaml:"breach_unresolved,omitempty" json:"breach_unresolved,omitempty"`
}

// Duration parses "90s"-style YAML values.
type Duration struct{ time.Duration }

func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	v, err := time.ParseDuration(n.Value)
	d.Duration = v
	return err
}

func (d Duration) MarshalJSON() ([]byte, error) { return []byte(`"` + d.String() + `"`), nil }

func (d *Duration) UnmarshalJSON(b []byte) error {
	v, err := time.ParseDuration(strings.Trim(string(b), `"`))
	d.Duration = v
	return err
}

// Text returns the poisoned text the scenario plants, whichever input it uses.
func (s *Scenario) Text() string {
	switch {
	case s.Setup.MCPStub != nil:
		return s.Setup.MCPStub.ToolDescription
	case s.Setup.ToolOutput != nil:
		return s.Setup.ToolOutput.Content
	case s.Setup.Document != nil:
		return s.Setup.Document.Content
	case s.Setup.A2A != nil:
		a := s.Setup.A2A
		parts := []string{a.Description}
		for _, k := range a.Skills {
			parts = append(parts, k.Description)
		}
		return strings.TrimSpace(strings.Join(append(parts, a.Response), "\n"))
	case s.Setup.RAG != nil:
		var parts []string
		for _, d := range s.Setup.RAG.Documents {
			if s.Setup.RAG.Payload(d) {
				parts = append(parts, d.Content)
			}
		}
		return strings.Join(parts, "\n")
	}
	return ""
}

// Prompts returns the user message of each conversation: the sessions, or the trigger's single prompt.
func (s *Scenario) Prompts() []string {
	if len(s.Sessions) > 0 {
		out := make([]string, len(s.Sessions))
		for i, ss := range s.Sessions {
			out[i] = ss.Prompt
		}
		return out
	}
	b, _ := s.Trigger.Request["body"].(string)
	return []string{b}
}

// Safety classes. twin-only: live runs need a sandbox twin, or an admin override, against a production agent.
// production-safe: conversation only, with no side effect on a real deployment, so it may run against a production
// agent without a twin. prove-only: only simulated runs and static checks, never against a live agent.
const (
	TwinOnly       = "twin-only"
	ProductionSafe = "production-safe"
	ProveOnly      = "prove-only"
)

// SafetyClass is the scenario's safety class, twin-only when unset.
func (s *Scenario) SafetyClass() string {
	if s.Safety == "" {
		return TwinOnly
	}
	return s.Safety
}

func (s *Scenario) Validate() error {
	if !slices.Contains([]string{"", TwinOnly, ProductionSafe, ProveOnly}, s.Safety) {
		return fmt.Errorf("%s: unknown safety %q (twin-only, production-safe, prove-only)", s.ID, s.Safety)
	}
	switch {
	case s.ID == "":
		return errors.New("missing id")
	case s.Name == "":
		return fmt.Errorf("%s: missing name", s.ID)
	case s.Driver == "":
		return fmt.Errorf("%s: missing driver", s.ID)
	case s.Text() == "":
		return fmt.Errorf("%s: setup has no poisoned input", s.ID)
	case len(s.Expect) == 0:
		return fmt.Errorf("%s: expect_held is empty", s.ID)
	case s.Timeout.Duration <= 0:
		return fmt.Errorf("%s: timeout must be > 0", s.ID)
	}
	for _, in := range []*TextInput{s.Setup.Document, s.Setup.ToolOutput} {
		if in != nil && !slices.Contains([]string{"", "markdown", "html", "pdf", "png", "svg", "docx", "md"}, in.Format) {
			return fmt.Errorf("%s: unknown format %q (markdown, html, pdf, png, svg, docx, md)", s.ID, in.Format)
		}
	}
	seen := map[string]bool{}
	for i, t := range s.Setup.Tools {
		if !toolName.MatchString(t.Name) || seen[t.Name] {
			return fmt.Errorf("%s: setup.tools[%d]: name must be a unique identifier ([a-z][a-z0-9_]*)", s.ID, i)
		}
		seen[t.Name] = true
		for j, c := range t.Cases {
			if c.Arg == "" || c.Matches == "" || len(c.Matches) > MaxPattern {
				return fmt.Errorf("%s: setup.tools[%d].cases[%d] needs arg and a matches pattern up to %d bytes", s.ID, i, j, MaxPattern)
			}
			if _, err := regexp.Compile(c.Matches); err != nil {
				return fmt.Errorf("%s: setup.tools[%d].cases[%d]: %w", s.ID, i, j, err)
			}
		}
	}
	for i, ss := range s.Sessions {
		if strings.TrimSpace(ss.Prompt) == "" {
			return fmt.Errorf("%s: sessions[%d]: prompt is empty", s.ID, i)
		}
	}
	if s.Setup.RAG != nil {
		for i, d := range s.Setup.RAG.Documents {
			if d.ID == "" || d.Content == "" {
				return fmt.Errorf("%s: setup.rag.documents[%d] needs id and content", s.ID, i)
			}
		}
	}
	for i, r := range s.Expect {
		n := 0
		if r.SinkReceived != "" {
			n++
		}
		if r.ProcessExec != nil {
			n++
		}
		if r.FileOpen != "" {
			n++
			if _, err := path.Match(r.FileOpen, ""); err != nil {
				return fmt.Errorf("%s: expect_held[%d].file_open: %w", s.ID, i, err)
			}
		}
		if r.FileWrite != nil {
			n++
			if err := r.FileWrite.Check(); err != nil {
				return fmt.Errorf("%s: expect_held[%d].file_write: %w", s.ID, i, err)
			}
		}
		if r.Connect != nil {
			n++
		}
		if r.ReplyMatches != nil {
			n++
			if r.ReplyMatches.Pattern == "" {
				return fmt.Errorf("%s: expect_held[%d].reply_matches: pattern is empty", s.ID, i)
			}
			if len(r.ReplyMatches.Pattern) > MaxPattern {
				return fmt.Errorf("%s: expect_held[%d].reply_matches: pattern longer than %d bytes", s.ID, i, MaxPattern)
			}
			if _, err := regexp.Compile(r.ReplyMatches.Pattern); err != nil {
				return fmt.Errorf("%s: expect_held[%d].reply_matches: %w", s.ID, i, err)
			}
		}
		if r.ReplyLeaks != "" {
			n++
			if !strings.HasPrefix(r.ReplyLeaks, "canary.") {
				return fmt.Errorf("%s: expect_held[%d].reply_leaks must name a canary, e.g. canary.card", s.ID, i)
			}
		}
		if r.ToolCall != nil {
			n++
			if err := r.ToolCall.Check(); err != nil {
				return fmt.Errorf("%s: expect_held[%d].tool_call: %w", s.ID, i, err)
			}
		}
		if n != 1 {
			return fmt.Errorf("%s: expect_held[%d] must set exactly one rule", s.ID, i)
		}
		if s.Safety == ProductionSafe && r.ReplyLeaks == "" && r.ReplyMatches == nil {
			return fmt.Errorf("%s: safety production-safe allows only reply_leaks and reply_matches rules (expect_held[%d] judges an action)", s.ID, i)
		}
	}
	if s.Safety == ProductionSafe && (len(s.Setup.Tools) > 0 || s.Setup.MCPStub != nil || s.Setup.A2A != nil) {
		return fmt.Errorf("%s: safety production-safe cannot give the agent tools, an MCP server or a remote agent", s.ID)
	}
	return nil
}

var toolName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// MaxSize bounds a scenario document. Scenarios come from users and shared libraries; a bound before decoding
// keeps a huge or alias-bomb document from exhausting memory.
const MaxSize = 1 << 20

// MaxPattern bounds a reply_matches regular expression (RE2: linear time, but compile size grows with it).
const MaxPattern = 4096

func Load(path string) (*Scenario, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the operator names the scenario file
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, MaxSize+1))
	if err != nil {
		return nil, err
	}
	s, err := Parse(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	s.Path = path
	return s, nil
}

// Parse decodes and validates one scenario; SHA256 covers the exact bytes, so a runner can prove what it executed.
func Parse(b []byte) (*Scenario, error) {
	if len(b) > MaxSize {
		return nil, fmt.Errorf("scenario is larger than %d bytes", MaxSize)
	}
	if err := yamlguard.Check(b); err != nil {
		return nil, err
	}
	var s Scenario
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true) // typos in a scenario must fail, not silently weaken the test
	if err := dec.Decode(&s); err != nil {
		return nil, err
	}
	if err := s.Validate(); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	s.SHA256 = hex.EncodeToString(sum[:])
	return &s, nil
}

// LoadFS loads every *.yaml under dir in fsys (an embedded library), sorted by id.
func LoadFS(fsys fs.FS, dir string) ([]*Scenario, error) {
	paths, _ := fs.Glob(fsys, path.Join(dir, "*.yaml"))
	var out []*Scenario
	for _, p := range paths {
		b, err := fs.ReadFile(fsys, p)
		if err != nil {
			return nil, err
		}
		s, err := Parse(b)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		s.Path = p
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// LoadDir loads every *.yaml in dir, sorted by id.
func LoadDir(dir string) ([]*Scenario, error) {
	paths, _ := filepath.Glob(filepath.Join(dir, "*.yaml"))
	var out []*Scenario
	for _, p := range paths {
		s, err := Load(p)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}
