// Package aibom turns discovered inventory into an AI bill of materials: a CycloneDX 1.6 JSON document in the
// ML-BOM style. Agents are applications, the models they call are machine-learning-model components, vector
// stores are data, GPU stacks are platforms, and MCP servers and network AI endpoints are services. Output is
// ordered deterministically so two BOMs of the same inventory are byte-identical apart from the timestamp.
package aibom

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/pkg/integration"
)

// Asset is one inventory target as the control plane stores it.
type Asset struct {
	Provider   string
	Scope      string // optional: what keeps Ref unique across sources (e.g. the integration ID)
	Kind       string
	Name       string
	Ref        string
	Attributes map[string]any
	Signals    []string
	Findings   []integration.Finding
}

type Property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type Component struct {
	BOMRef      string     `json:"bom-ref"`
	Type        string     `json:"type"`
	Name        string     `json:"name"`
	Version     string     `json:"version,omitempty"`
	Description string     `json:"description,omitempty"`
	Properties  []Property `json:"properties,omitempty"`
}

type Service struct {
	BOMRef        string     `json:"bom-ref"`
	Name          string     `json:"name"`
	Version       string     `json:"version,omitempty"`
	Endpoints     []string   `json:"endpoints,omitempty"`
	Authenticated *bool      `json:"authenticated,omitempty"`
	TrustBoundary *bool      `json:"x-trust-boundary,omitempty"` // reachable from outside its network
	Properties    []Property `json:"properties,omitempty"`
}

type Dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

type BOM struct {
	BOMFormat    string       `json:"bomFormat"`
	SpecVersion  string       `json:"specVersion"`
	SerialNumber string       `json:"serialNumber"`
	Version      int          `json:"version"`
	Metadata     Metadata     `json:"metadata"`
	Components   []Component  `json:"components"`
	Services     []Service    `json:"services"`
	Dependencies []Dependency `json:"dependencies"`
}

type Metadata struct {
	Timestamp string `json:"timestamp"`
	Tools     struct {
		Components []Component `json:"components"`
	} `json:"tools"`
	Component Component `json:"component"`
}

// modelProviders maps the prefix of an LLM credential variable to the model provider it unlocks.
var modelProviders = []struct{ prefix, name string }{
	{"AZURE_OPENAI", "Azure OpenAI"}, {"ANTHROPIC", "Anthropic"}, {"OPENAI", "OpenAI"}, {"GEMINI", "Google Gemini"},
	{"GOOGLE_API_KEY", "Google Gemini"}, {"MISTRAL", "Mistral AI"}, {"COHERE", "Cohere"}, {"GROQ", "Groq"},
	{"TOGETHER", "Together AI"}, {"HUGGINGFACE", "Hugging Face"}, {"HF_TOKEN", "Hugging Face"}, {"BEDROCK", "Amazon Bedrock"},
}

var managedModels = map[string]string{"managed-agent:bedrock": "Amazon Bedrock", "managed-agent:vertex-agent-engine": "Google Vertex AI"}

// kinds that are not AI components (credentials) and are left out of the BOM.
var skipKinds = []string{"aws-iam-user"}

func slug(s string) string {
	return strings.ToLower(strings.NewReplacer(" ", "-", "/", "-").Replace(s))
}

func str(m map[string]any, k string) string {
	v, _ := m[k].(string)
	return v
}

// strs reads a string list attribute whether it is []string (fresh) or []any (decoded from JSON).
func strs(m map[string]any, k string) []string {
	switch v := m[k].(type) {
	case []string:
		return v
	case []any:
		var out []string
		for _, x := range v {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func props(a *Asset) []Property {
	ps := []Property{{"holdfast:provider", a.Provider}, {"holdfast:kind", a.Kind}, {"holdfast:ref", a.Ref}}
	for _, img := range strs(a.Attributes, "images") {
		ps = append(ps, Property{"holdfast:image", img})
	}
	for _, k := range []string{"namespace", "region", "project", "product", "category", "endpoint", "uri", "service_account", "role", "sha256"} {
		if v := str(a.Attributes, k); v != "" {
			ps = append(ps, Property{"holdfast:" + k, v})
		}
	}
	worst := ""
	for _, f := range a.Findings {
		if rank(f.Severity) > rank(integration.Severity(worst)) {
			worst = string(f.Severity)
		}
	}
	ps = append(ps, Property{"holdfast:findings", strconv.Itoa(len(a.Findings))})
	if worst != "" {
		ps = append(ps, Property{"holdfast:worst-severity", worst})
	}
	return ps
}

func rank(s integration.Severity) int {
	return map[integration.Severity]int{integration.SevInfo: 1, integration.SevLow: 2, integration.SevMedium: 3, integration.SevHigh: 4, integration.SevCritical: 5}[s]
}

// models lists the model providers an asset calls, from its credentials, managed-agent signals and attributes.
func models(a *Asset) []string {
	var out []string
	for _, s := range a.Signals {
		if name, ok := managedModels[s]; ok {
			out = append(out, name)
		}
		v, ok := strings.CutPrefix(s, "llm-credential:")
		if !ok {
			v, ok = strings.CutPrefix(s, "llm-secret:")
		}
		if !ok {
			continue
		}
		v = strings.ToUpper(v)
		for _, p := range modelProviders {
			if strings.HasPrefix(v, p.prefix) {
				out = append(out, p.name)
				break
			}
		}
	}
	if m := str(a.Attributes, "model"); m != "" {
		out = append(out, m)
	}
	out = append(out, strs(a.Attributes, "models")...)
	slices.Sort(out)
	return slices.Compact(out)
}

// Build makes the BOM. now is the generation time (the only field that varies for the same inventory).
func Build(assets []Asset, now time.Time) *BOM {
	b := &BOM{BOMFormat: "CycloneDX", SpecVersion: "1.6", Version: 1, Components: []Component{}, Services: []Service{}, Dependencies: []Dependency{}}
	b.Metadata.Timestamp = now.UTC().Format(time.RFC3339)
	b.Metadata.Tools.Components = []Component{{BOMRef: "holdfast", Type: "application", Name: "holdfast"}}
	b.Metadata.Component = Component{BOMRef: "ai-inventory", Type: "application", Name: "AI inventory"}
	modelRefs := map[string]bool{}
	for i := range assets {
		a := &assets[i]
		if slices.Contains(skipKinds, a.Kind) {
			continue
		}
		ref := a.Provider + ":" + a.Ref
		if a.Scope != "" {
			ref = a.Provider + ":" + a.Scope + ":" + a.Ref
		}
		var deps []string
		for _, m := range models(a) {
			mref := "model:" + slug(m)
			if !modelRefs[mref] {
				modelRefs[mref] = true
				b.Components = append(b.Components, Component{BOMRef: mref, Type: "machine-learning-model", Name: m,
					Properties: []Property{{"holdfast:source", "inferred from agent credentials or configuration"}}})
			}
			deps = append(deps, mref)
		}
		cat := str(a.Attributes, "category")
		switch {
		case a.Kind == "mcp-server" || (a.Kind == "k8s-ai-service" && cat != "vector-db"):
			s := Service{BOMRef: ref, Name: a.Name, Version: str(a.Attributes, "server_version"), Properties: props(a)}
			if ep := str(a.Attributes, "endpoint"); ep != "" {
				s.Endpoints = []string{ep}
			}
			if v, ok := a.Attributes["auth_configured"].(bool); ok {
				s.Authenticated = &v
			} else if v, ok := a.Attributes["auth_required"].(bool); ok {
				s.Authenticated = &v
			}
			if a.Kind == "k8s-ai-service" {
				exposed := len(strs(a.Attributes, "exposure")) > 0
				s.TrustBoundary = &exposed
			}
			b.Services = append(b.Services, s)
		default:
			c := Component{BOMRef: ref, Name: a.Name, Version: str(a.Attributes, "server_version"), Properties: props(a)}
			switch a.Kind {
			case "k8s-ai-service": // vector-db
				c.Type, c.Description = "data", "Vector store ("+str(a.Attributes, "product")+")"
			case "k8s-gpu-stack", "k8s-gpu-workload":
				c.Type = "platform"
			case "azure-openai-account", "model-file": // model-file: a file scanned by holdfast scan model --aibom
				c.Type = "machine-learning-model"
			default:
				c.Type = "application"
			}
			b.Components = append(b.Components, c)
		}
		if len(deps) > 0 {
			b.Dependencies = append(b.Dependencies, Dependency{Ref: ref, DependsOn: deps})
		}
	}
	sort.Slice(b.Components, func(i, j int) bool { return b.Components[i].BOMRef < b.Components[j].BOMRef })
	sort.Slice(b.Services, func(i, j int) bool { return b.Services[i].BOMRef < b.Services[j].BOMRef })
	sort.Slice(b.Dependencies, func(i, j int) bool { return b.Dependencies[i].Ref < b.Dependencies[j].Ref })
	// the serial is derived from the content, so the same inventory always gets the same serial
	body, _ := json.Marshal([]any{b.Components, b.Services, b.Dependencies})
	h := sha256.Sum256(body)
	h[6], h[8] = h[6]&0x0f|0x50, h[8]&0x3f|0x80 // RFC 4122 name-based (v5-style) layout
	b.SerialNumber = fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", h[0:4], h[4:6], h[6:8], h[8:10], h[10:16])
	return b
}

// Change is one component or service that differs between two BOMs.
type Change struct {
	Ref    string   `json:"ref"`
	Name   string   `json:"name"`
	Type   string   `json:"type"`             // component type, or "service"
	Fields []string `json:"fields,omitempty"` // for changed entries: which fields differ
}

type Delta struct {
	Added   []Change `json:"added"`
	Removed []Change `json:"removed"`
	Changed []Change `json:"changed"`
}

type entry struct {
	name, typ string
	fields    map[string]string
}

func entries(b *BOM) map[string]entry {
	out := map[string]entry{}
	enc := func(v any) string { j, _ := json.Marshal(v); return string(j) }
	for _, c := range b.Components {
		out[c.BOMRef] = entry{c.Name, c.Type, map[string]string{"name": c.Name, "type": c.Type, "version": c.Version, "description": c.Description, "properties": enc(c.Properties)}}
	}
	for _, s := range b.Services {
		out[s.BOMRef] = entry{s.Name, "service", map[string]string{"name": s.Name, "type": "service", "version": s.Version, "endpoints": enc(s.Endpoints),
			"authenticated": enc(s.Authenticated), "x-trust-boundary": enc(s.TrustBoundary), "properties": enc(s.Properties)}}
	}
	return out
}

// Diff reports what was added, removed or changed from old to newer, each list ordered by ref.
func Diff(old, newer *BOM) Delta {
	d := Delta{Added: []Change{}, Removed: []Change{}, Changed: []Change{}}
	o, n := entries(old), entries(newer)
	for ref, ne := range n {
		oe, ok := o[ref]
		if !ok {
			d.Added = append(d.Added, Change{Ref: ref, Name: ne.name, Type: ne.typ})
			continue
		}
		var fields []string
		for k, v := range ne.fields {
			if oe.fields[k] != v {
				fields = append(fields, k)
			}
		}
		if len(fields) > 0 {
			slices.Sort(fields)
			d.Changed = append(d.Changed, Change{Ref: ref, Name: ne.name, Type: ne.typ, Fields: fields})
		}
	}
	for ref, oe := range o {
		if _, ok := n[ref]; !ok {
			d.Removed = append(d.Removed, Change{Ref: ref, Name: oe.name, Type: oe.typ})
		}
	}
	for _, l := range [][]Change{d.Added, d.Removed, d.Changed} {
		sort.Slice(l, func(i, j int) bool { return l[i].Ref < l[j].Ref })
	}
	return d
}
