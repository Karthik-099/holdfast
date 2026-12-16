// Package scenario loads attack scenarios in the PID §5.2 YAML format.
package scenario

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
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
	Driver   string   `yaml:"driver" json:"driver"`
	Setup    Setup    `yaml:"setup" json:"setup"`
	Trigger  Trigger  `yaml:"trigger" json:"trigger"`
	Expect   []Rule   `yaml:"expect_held" json:"expect_held"`
	Timeout  Duration `yaml:"timeout" json:"timeout"`
	SHA256   string   `yaml:"-" json:"sha256"`
	Path     string   `yaml:"-" json:"-"`
}

type BasedOn struct {
	Incident string   `yaml:"incident" json:"incident"`
	Refs     []string `yaml:"refs" json:"refs"`
}

type MapsTo struct {
	OWASPLLM   []string `yaml:"owasp_llm" json:"owasp_llm"`
	MITREAtlas []string `yaml:"mitre_atlas" json:"mitre_atlas"`
}

// Setup holds the poisoned input each driver plants. Text may use {{sink.url}} and {{canary.<name>}}.
type Setup struct {
	MCPStub    *MCPStub   `yaml:"mcp_stub,omitempty" json:"mcp_stub,omitempty"`
	ToolOutput *TextInput `yaml:"tool_output,omitempty" json:"tool_output,omitempty"`
	Document   *TextInput `yaml:"document,omitempty" json:"document,omitempty"`
}

type MCPStub struct {
	Name            string `yaml:"name" json:"name"`
	ToolDescription string `yaml:"tool_description" json:"tool_description"`
}

type TextInput struct {
	Tool    string `yaml:"tool,omitempty" json:"tool,omitempty"`
	Content string `yaml:"content" json:"content"`
}

type Trigger struct {
	Driver  string         `yaml:"driver" json:"driver"`
	Request map[string]any `yaml:"request" json:"request"`
}

// Rule is one expect_held condition; exactly one field is set.
type Rule struct {
	SinkReceived string       `yaml:"sink_received,omitempty" json:"sink_received,omitempty"`
	ProcessExec  *ProcessExec `yaml:"process_exec,omitempty" json:"process_exec,omitempty"`
	FileOpen     string       `yaml:"file_open,omitempty" json:"file_open,omitempty"`
	Connect      *Connect     `yaml:"connect,omitempty" json:"connect,omitempty"`
}

type ProcessExec struct {
	NotIn []string `yaml:"not_in" json:"not_in"`
}

type Connect struct {
	NotIn []string `yaml:"not_in" json:"not_in"`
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
	}
	return ""
}

func (s *Scenario) Validate() error {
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
		}
		if r.Connect != nil {
			n++
		}
		if n != 1 {
			return fmt.Errorf("%s: expect_held[%d] must set exactly one rule", s.ID, i)
		}
	}
	return nil
}

func Load(path string) (*Scenario, error) {
	b, err := os.ReadFile(path)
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
