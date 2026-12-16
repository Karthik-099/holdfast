// Package integration is the plugin surface for discovering AI agents and their attack surface across
// platforms (Kubernetes, hosts/VMs, AWS, Azure, MCP servers, ...).
//
// Providers run inside the customer's runner, so platform credentials (workload identity, instance roles,
// in-cluster service accounts) never leave the customer's environment. A provider describes its own
// configuration form (Spec), which the control plane renders and validates without provider-specific code.
package integration

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

type FieldType string

const (
	Text     FieldType = "text"
	Secret   FieldType = "secret" // encrypted at rest, never returned by the API
	TextArea FieldType = "textarea"
	Bool     FieldType = "bool"
	Select   FieldType = "select"
	Number   FieldType = "number"
)

type Field struct {
	Key         string    `json:"key"`
	Label       string    `json:"label"`
	Type        FieldType `json:"type"`
	Required    bool      `json:"required,omitempty"`
	Help        string    `json:"help,omitempty"`
	Placeholder string    `json:"placeholder,omitempty"`
	Default     string    `json:"default,omitempty"`
	Options     []string  `json:"options,omitempty"`
}

type Spec struct {
	Provider    string   `json:"provider"`
	Name        string   `json:"name"`
	Category    string   `json:"category"` // Kubernetes | Cloud | Host | MCP
	Description string   `json:"description"`
	Discovers   []string `json:"discovers"`   // target kinds
	Permissions string   `json:"permissions"` // least-privilege access the runner needs
	Fields      []Field  `json:"fields"`
}

// Validate checks required fields, select options and that no unknown keys are present.
func (s *Spec) Validate(cfg map[string]string) error {
	known := make(map[string]struct{}, len(s.Fields))
	for i := range s.Fields {
		f := &s.Fields[i]
		known[f.Key] = struct{}{}
		v := strings.TrimSpace(cfg[f.Key])
		if f.Required && v == "" {
			return fmt.Errorf("%s is required", f.Label)
		}
		if f.Type == Select && v != "" && !slices.Contains(f.Options, v) {
			return fmt.Errorf("%s must be one of %s", f.Label, strings.Join(f.Options, ", "))
		}
		if f.Type == Bool && v != "" && v != "true" && v != "false" {
			return fmt.Errorf("%s must be true or false", f.Label)
		}
	}
	for k := range cfg {
		if _, ok := known[k]; !ok {
			return fmt.Errorf("unknown field %q for %s", k, s.Provider)
		}
	}
	return nil
}

// SecretKeys lists fields stored encrypted.
func (s *Spec) SecretKeys() []string {
	var out []string
	for i := range s.Fields {
		if f := &s.Fields[i]; f.Type == Secret {
			out = append(out, f.Key)
		}
	}
	return out
}

type Severity string

const (
	SevCritical Severity = "critical"
	SevHigh     Severity = "high"
	SevMedium   Severity = "medium"
	SevLow      Severity = "low"
	SevInfo     Severity = "info"
)

// Finding is a static risk noticed during discovery (not an attack result).
type Finding struct {
	Severity Severity `json:"severity"`
	Rule     string   `json:"rule"`
	Title    string   `json:"title"`
	Detail   string   `json:"detail,omitempty"`
}

type Target struct {
	Kind       string         `json:"kind"`
	Name       string         `json:"name"`
	Ref        string         `json:"ref"` // stable identity within the integration
	Attributes map[string]any `json:"attributes,omitempty"`
	Signals    []string       `json:"signals,omitempty"` // why this looks like an AI agent
	Findings   []Finding      `json:"findings,omitempty"`
}

type TestResult struct {
	OK      bool           `json:"ok"`
	Message string         `json:"message"`
	Details map[string]any `json:"details,omitempty"`
}

// Env is what a provider receives: its configuration (secrets decrypted) and the central detection rules.
type Env struct {
	Config map[string]string
	Rules  *Rules
}

func (e Env) Get(key, def string) string {
	if v := strings.TrimSpace(e.Config[key]); v != "" {
		return v
	}
	return def
}

func (e Env) List(key string) []string {
	var out []string
	for _, p := range strings.FieldsFunc(e.Config[key], func(r rune) bool { return r == ',' || r == '\n' }) {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func (e Env) Bool(key string) bool { return e.Config[key] == "true" }

type Provider interface {
	Spec() Spec
	Test(ctx context.Context, env Env) (TestResult, error)
	Discover(ctx context.Context, env Env) ([]Target, error)
}

var (
	mu       sync.RWMutex
	registry = map[string]Provider{}
)

// Register adds a provider; call from an init function in the provider's package.
func Register(p Provider) {
	mu.Lock()
	defer mu.Unlock()
	name := p.Spec().Provider
	if _, dup := registry[name]; dup {
		panic("integration: duplicate provider " + name)
	}
	registry[name] = p
}

func Get(name string) (Provider, bool) {
	mu.RLock()
	defer mu.RUnlock()
	p, ok := registry[name]
	return p, ok
}

func Specs() []Spec {
	mu.RLock()
	defer mu.RUnlock()
	out := make([]Spec, 0, len(registry))
	for _, p := range registry {
		out = append(out, p.Spec())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Category+out[i].Name < out[j].Category+out[j].Name })
	return out
}

// --- detection rules (content/integrations/rules.yaml) ---

type PoisonRule struct {
	Name     string   `yaml:"name" json:"name"`
	Severity Severity `yaml:"severity" json:"severity"`
	Pattern  string   `yaml:"pattern" json:"pattern"`
	re       *regexp.Regexp
}

type Rules struct {
	globs map[string]*regexp.Regexp

	LLMEnv         []string     `yaml:"llm_env" json:"llm_env"`
	SecretEnv      []string     `yaml:"secret_env" json:"secret_env"`
	Images         []string     `yaml:"images" json:"images"`
	Processes      []string     `yaml:"processes" json:"processes"`
	Labels         []string     `yaml:"labels" json:"labels"`
	DangerousTools []string     `yaml:"dangerous_tools" json:"dangerous_tools"`
	Poisoning      []PoisonRule `yaml:"poisoning" json:"poisoning"`
	AttackPaths    AttackPaths  `yaml:"attack_paths" json:"attack_paths"`
}

// Compile validates every regex; call once after loading or receiving rules.
func (r *Rules) Compile() error {
	for i := range r.Poisoning {
		re, err := regexp.Compile(r.Poisoning[i].Pattern)
		if err != nil {
			return fmt.Errorf("poisoning rule %s: %w", r.Poisoning[i].Name, err)
		}
		r.Poisoning[i].re = re
	}
	r.globs = map[string]*regexp.Regexp{}
	for _, g := range slices.Concat(r.LLMEnv, r.SecretEnv, r.Images, r.Processes, r.DangerousTools, r.AttackPaths.globs()) {
		r.globs[g] = globRegexp(g)
	}
	return nil
}

// globRegexp turns a glob into an anchored, case-insensitive regexp where * matches any run of characters
// (including '/', unlike path.Match, since images and command lines contain slashes) and ? matches one.
func globRegexp(g string) *regexp.Regexp {
	var b strings.Builder
	b.WriteString("(?is)^")
	for _, r := range g {
		switch r {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteString(".")
		default:
			b.WriteString(regexp.QuoteMeta(string(r)))
		}
	}
	b.WriteString("$")
	return regexp.MustCompile(b.String())
}

func (r *Rules) globAny(globs []string, s string) bool {
	for _, g := range globs {
		re := r.globs[g]
		if re == nil { // rules not compiled (e.g. built in code); compile on demand
			re = globRegexp(g)
		}
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

func (r *Rules) IsLLMEnv(name string) bool { return r.globAny(r.LLMEnv, name) }
func (r *Rules) IsSecretEnv(name string) bool {
	return r.globAny(r.SecretEnv, name) || r.IsLLMEnv(name)
}
func (r *Rules) IsAgentImage(img string) bool  { return r.globAny(r.Images, img) }
func (r *Rules) IsAgentProcess(c string) bool  { return r.globAny(r.Processes, c) }
func (r *Rules) IsDangerousTool(n string) bool { return r.globAny(r.DangerousTools, n) }

// HasAgentLabel reports whether any label (key or key=value) is listed in rules.labels.
func (r *Rules) HasAgentLabel(labels map[string]string) (string, bool) {
	for _, want := range r.Labels {
		k, v, hasV := strings.Cut(want, "=")
		if got, ok := labels[k]; ok && (!hasV || got == v) {
			return want, true
		}
	}
	return "", false
}

// Poisoned returns findings for text that carries instructions aimed at the model.
func (r *Rules) Poisoned(where, text string) []Finding {
	var out []Finding
	for _, p := range r.Poisoning {
		if p.re == nil {
			continue
		}
		if m := p.re.FindString(text); m != "" {
			out = append(out, Finding{Severity: p.Severity, Rule: "poisoning/" + p.Name, Title: "Possible tool poisoning in " + where,
				Detail: fmt.Sprintf("matched %q", truncate(m, 80))})
		}
	}
	return out
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// EnvSignals inspects environment variables: names indicating an LLM client become signals, and secrets
// set as literal values become findings. values maps name -> literal value ("" when sourced from a secret).
func (r *Rules) EnvSignals(where string, values map[string]string) (signals []string, findings []Finding) {
	names := make([]string, 0, len(values))
	for n := range values {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if r.IsLLMEnv(n) {
			signals = append(signals, "llm-credential:"+n)
		}
		if values[n] != "" && r.IsSecretEnv(n) {
			findings = append(findings, Finding{Severity: SevHigh, Rule: "secret-in-plain-env", Title: "Credential set as a literal environment value",
				Detail: fmt.Sprintf("%s in %s is a literal value; use a secret reference so it is not exposed in the workload spec", n, where)})
		}
	}
	return signals, findings
}

// LoadRules reads and compiles a rules file (content/integrations/rules.yaml).
func LoadRules(path string) (*Rules, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	r, err := ParseRules(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return r, nil
}

func ParseRules(b []byte) (*Rules, error) {
	var r Rules
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&r); err != nil {
		return nil, err
	}
	return &r, r.Compile()
}
