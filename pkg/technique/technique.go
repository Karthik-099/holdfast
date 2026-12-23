// Package technique is the attack-path technique catalogue: one YAML file per technique in techniques/, embedded
// in the binary. A technique is one hop of an attack path: what the attacker must already hold (Needs), what the
// hop gives them (Grants), how Holdfast proves it and how to detect and mitigate it.
package technique

import (
	"bytes"
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	holdfast "github.com/Karthik-099/holdfast"
)

// Technique is one file of techniques/ (schemas/technique.schema.json).
type Technique struct {
	ID       string `yaml:"id" json:"id"`
	Name     string `yaml:"name" json:"name"`
	Tactic   string `yaml:"tactic" json:"tactic"`
	Platform string `yaml:"platform" json:"platform"`
	Summary  string `yaml:"summary" json:"summary"`
	Needs    struct {
		Kind    string   `yaml:"kind" json:"kind"`
		Actions []string `yaml:"actions,omitempty" json:"actions,omitempty"` // permissions any one of which enables the hop
	} `yaml:"needs" json:"needs"`
	Grants struct {
		Kind string `yaml:"kind" json:"kind"`
	} `yaml:"grants" json:"grants"`
	Safety string `yaml:"safety" json:"safety"` // production_safe | outside_production | prove_only
	Proof  string `yaml:"proof" json:"proof"`   // canary | access_review | policy_simulation | config
	Sigma  string `yaml:"sigma" json:"sigma"`
	D3FEND struct {
		ID   string `yaml:"id" json:"id"`
		Name string `yaml:"name" json:"name"`
	} `yaml:"d3fend" json:"d3fend"`
	ATLAS    string `yaml:"atlas,omitempty" json:"atlas,omitempty"`
	OWASPLLM string `yaml:"owasp_llm,omitempty" json:"owasp_llm,omitempty"`
	Tripwire string `yaml:"tripwire,omitempty" json:"tripwire,omitempty"` // tripwire kind that watches this hop
}

// Node kinds a technique may need or grant.
var Kinds = []string{"entry", "agent", "workload", "k8s_service_account", "k8s_secret", "k8s_namespace", "k8s_cluster_admin",
	"iam_role", "s3_bucket", "aws_secret", "database", "cloud_admin", "gcp_service_account", "gcs_bucket", "azure_identity",
	"azure_key_vault", "azure_storage", "external"}

var (
	idRe      = regexp.MustCompile(`^hf\.(ai|k8s|aws|gcp|azure)\.([a-z_]+)\.\d{3}$`)
	d3fendRe  = regexp.MustCompile(`^D3-[A-Z]+$`)
	tactics   = []string{"initial_access", "execution", "credential_access", "lateral_movement", "privilege_escalation", "collection", "exfiltration"}
	platforms = map[string]string{"ai": "ai", "k8s": "kubernetes", "aws": "aws", "gcp": "gcp", "azure": "azure"}
	safeties  = []string{"production_safe", "outside_production", "prove_only"}
	proofs    = []string{"canary", "access_review", "policy_simulation", "config"}
	tripwires = []string{"url", "api", "document", "mcp", "prompt", "rag", "env", "ticket"}
)

// Validate checks one technique against the schema's rules.
func (t *Technique) Validate() error {
	m := idRe.FindStringSubmatch(t.ID)
	switch {
	case m == nil:
		return fmt.Errorf("id %q is not hf.<platform>.<tactic>.NNN", t.ID)
	case m[2] != t.Tactic || !slices.Contains(tactics, t.Tactic):
		return fmt.Errorf("%s: tactic %q does not match the id or is unknown", t.ID, t.Tactic)
	case platforms[m[1]] != t.Platform:
		return fmt.Errorf("%s: platform %q does not match the id", t.ID, t.Platform)
	case t.Name == "" || len(t.Name) > 120 || t.Summary == "" || len(t.Summary) > 300:
		return fmt.Errorf("%s: name and summary are required (at most 120 and 300 characters)", t.ID)
	case !slices.Contains(Kinds, t.Needs.Kind) || !slices.Contains(Kinds, t.Grants.Kind):
		return fmt.Errorf("%s: needs.kind %q or grants.kind %q is not a node kind", t.ID, t.Needs.Kind, t.Grants.Kind)
	case !slices.Contains(safeties, t.Safety):
		return fmt.Errorf("%s: safety %q is not one of %v", t.ID, t.Safety, safeties)
	case !slices.Contains(proofs, t.Proof):
		return fmt.Errorf("%s: proof %q is not one of %v", t.ID, t.Proof, proofs)
	case (t.Proof == "access_review" || t.Proof == "policy_simulation") && len(t.Needs.Actions) == 0:
		return fmt.Errorf("%s: a %s proof needs the actions to check", t.ID, t.Proof)
	case !d3fendRe.MatchString(t.D3FEND.ID) || t.D3FEND.Name == "":
		return fmt.Errorf("%s: d3fend id %q is not D3-XXX or has no name", t.ID, t.D3FEND.ID)
	case t.Tripwire != "" && !slices.Contains(tripwires, t.Tripwire):
		return fmt.Errorf("%s: tripwire %q is not a tripwire kind", t.ID, t.Tripwire)
	case t.Platform == "ai" && (t.ATLAS == "" || t.OWASPLLM == ""):
		return fmt.Errorf("%s: AI techniques map to MITRE ATLAS and the OWASP LLM Top 10", t.ID)
	}
	var sigma struct {
		Title     string         `yaml:"title"`
		Logsource map[string]any `yaml:"logsource"`
		Detection map[string]any `yaml:"detection"`
	}
	if err := yaml.Unmarshal([]byte(t.Sigma), &sigma); err != nil || sigma.Title == "" || len(sigma.Logsource) == 0 || sigma.Detection["condition"] == nil {
		return fmt.Errorf("%s: sigma is not a Sigma rule with title, logsource and detection.condition", t.ID)
	}
	return nil
}

// Parse reads and validates one technique file; unknown fields are refused.
func Parse(b []byte) (*Technique, error) {
	var t Technique
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&t); err != nil {
		return nil, err
	}
	return &t, t.Validate()
}

// Catalogue is the loaded technique set.
type Catalogue struct {
	All  []*Technique
	byID map[string]*Technique
}

// LoadFS reads every *.yaml of fsys. Each file must be named after its id.
func LoadFS(fsys fs.FS, dir string) (*Catalogue, error) {
	files, err := fs.Glob(fsys, dir+"/*.yaml")
	if err != nil {
		return nil, err
	}
	c := &Catalogue{byID: map[string]*Technique{}}
	for _, f := range files {
		b, err := fs.ReadFile(fsys, f)
		if err != nil {
			return nil, err
		}
		t, err := Parse(b)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		if f != dir+"/"+t.ID+".yaml" {
			return nil, fmt.Errorf("%s: file name must be %s.yaml", f, t.ID)
		}
		c.byID[t.ID] = t
		c.All = append(c.All, t)
	}
	sort.Slice(c.All, func(i, j int) bool { return c.All[i].ID < c.All[j].ID })
	return c, nil
}

// Builtin is the embedded catalogue. It is validated by tests, so a load error is a build bug.
var Builtin = sync.OnceValue(func() *Catalogue {
	c, err := LoadFS(holdfast.Techniques, "techniques")
	if err != nil {
		panic(err)
	}
	return c
})

// Get returns the technique with id, or nil.
func (c *Catalogue) Get(id string) *Technique { return c.byID[id] }

// Find matches an id or a name, case-insensitively (imported paths name techniques their own way).
func (c *Catalogue) Find(s string) *Technique {
	if t := c.byID[s]; t != nil {
		return t
	}
	for _, t := range c.All {
		if strings.EqualFold(t.Name, strings.TrimSpace(s)) {
			return t
		}
	}
	return nil
}
