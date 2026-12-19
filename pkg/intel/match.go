package intel

import (
	"fmt"
	"regexp"
	"strings"
)

// Component is one thing in an organisation's AI inventory that a vulnerability can affect.
type Component struct {
	AssetKind string `json:"asset_kind"` // agent | package | mcp-server | model | image
	AssetRef  string `json:"asset_ref"`  // stable id: target id, agent id, image reference
	AssetName string `json:"asset_name"`
	AgentID   string `json:"agent_id,omitempty"`
	Ecosystem string `json:"ecosystem,omitempty"` // OSV name (PyPI, npm, Go), "image", or "" when unknown
	Name      string `json:"name"`                // package, image repository, or product name
	Version   string `json:"version,omitempty"`
	Product   string `json:"product,omitempty"` // model-serving product (Ollama, vLLM...) when known
}

// Match is why a vulnerability applies to a component.
type Match struct {
	Component Component `json:"component"`
	Reason    string    `json:"reason"`
	// Confirmed is true when the component's version was checked against the affected range.
	Confirmed bool `json:"confirmed"`
}

// products maps an image repository or MCP/server name fragment to the product name advisories use, and the
// package that carries that product's advisories.
type product struct {
	fragment, product, ecosystem, pkg string
	re                                *regexp.Regexp
}

var products = compileProducts([]product{
	{"ollama", "Ollama", "Go", "github.com/ollama/ollama", nil},
	{"vllm", "vLLM", "PyPI", "vllm", nil},
	{"tritonserver", "Triton Inference Server", "", "", nil},
	{"litellm", "LiteLLM", "PyPI", "litellm", nil},
	{"open-webui", "Open WebUI", "PyPI", "open-webui", nil},
	{"text-generation-inference", "text-generation-inference", "", "", nil},
	{"langflow", "Langflow", "PyPI", "langflow", nil},
	{"flowise", "Flowise", "npm", "flowise", nil},
	{"llama.cpp", "llama.cpp", "", "", nil},
	{"localai", "LocalAI", "Go", "github.com/mudler/localai", nil},
	{"dify", "Dify", "", "", nil},
})

func compileProducts(ps []product) []product {
	for i := range ps {
		ps[i].re = regexp.MustCompile(`(?i)(^|[^\pL\pN])` + regexp.QuoteMeta(ps[i].product) + `($|[^\pL\pN])`)
	}
	return ps
}

func productFor(name string) *product {
	n := strings.ToLower(name)
	for i := range products {
		if strings.Contains(n, products[i].fragment) || strings.EqualFold(name, products[i].product) {
			return &products[i]
		}
	}
	return nil
}

// ProductOf names the model-serving or agent product an image or server name is, if it is one.
func ProductOf(name string) (product, ecosystem, pkg string) {
	if p := productFor(name); p != nil {
		return p.product, p.ecosystem, p.pkg
	}
	return "", "", ""
}

var versionTag = regexp.MustCompile(`^v?\d`)

// ImageVersion splits "registry/repo:tag@sha256:..." into repository and tag ("" when untagged or "latest").
func ImageVersion(ref string) (repo, tag string) {
	ref, _, _ = strings.Cut(ref, "@")
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		repo, tag = ref[:i], ref[i+1:]
	} else {
		repo = ref
	}
	if tag == "latest" || !versionTag.MatchString(tag) {
		tag = ""
	}
	tag, _, _ = strings.Cut(tag, "-") // "0.6.3-cuda" → "0.6.3"
	return repo, tag
}

func normName(eco, n string) string {
	n = strings.ToLower(strings.TrimSpace(n))
	if strings.EqualFold(eco, "PyPI") { // PEP 503 normalisation
		n = strings.NewReplacer("_", "-", ".", "-").Replace(n)
	}
	return n
}

// MatchItem returns every component that the vulnerability affects. Package data wins: a component with a
// version is matched only when the version is inside an affected range. Without package data (NVD, KEV), a
// model-serving component matches when the advisory names its product; its version cannot be checked.
func MatchItem(it *Item, comps []Component) []Match {
	var out []Match
	text := it.Title + " " + it.Summary
	for _, c := range comps {
		m, ok, listed := matchPackages(it, c)
		if ok {
			out = append(out, m)
			continue
		}
		if listed || len(it.Packages) > 0 && c.Ecosystem != "" && c.Ecosystem != "image" {
			continue // the advisory lists its packages and this version, or this package, is not affected
		}
		p := productFor(c.Product)
		if p == nil {
			p = productFor(c.Name)
		}
		if p != nil && p.re.MatchString(text) {
			out = append(out, Match{Component: c, Reason: fmt.Sprintf("advisory names %s; version %s not checked against it", p.product, orUnknown(c.Version))})
		}
	}
	return out
}

func orUnknown(v string) string {
	if v == "" {
		return "unknown"
	}
	return v
}

// matchPackages reports a match, and whether the advisory lists the component's package at all.
func matchPackages(it *Item, c Component) (Match, bool, bool) {
	eco, name, version := c.Ecosystem, c.Name, c.Version
	if eco == "image" || eco == "" { // a model-server image is checked against its product's package advisories
		if _, peco, pkg := ProductOf(c.Name); pkg != "" {
			eco, name = peco, pkg
		} else if eco == "image" {
			return Match{}, false, false
		}
	}
	listed := false
	for _, p := range it.Packages {
		if eco != "" && !strings.EqualFold(p.Ecosystem, eco) || normName(p.Ecosystem, p.Name) != normName(p.Ecosystem, name) {
			continue
		}
		listed = true
		if version == "" {
			return Match{Component: c, Reason: fmt.Sprintf("%s %s is listed as affected; the deployed version is unknown", p.Ecosystem, p.Name)}, true, true
		}
		affected, known := Affected(p.Ecosystem, version, p.Ranges)
		switch {
		case affected:
			return Match{Component: c, Confirmed: true, Reason: fmt.Sprintf("%s %s %s is inside an affected range%s", p.Ecosystem, p.Name, version, fixedIn(p))}, true, true
		case !known && len(p.Fixed) == 0:
			return Match{Component: c, Reason: fmt.Sprintf("%s %s is listed as affected; no version range to check %s against", p.Ecosystem, p.Name, version)}, true, true
		case !known:
			// only "fixed" versions known: affected when below every fixed version
			below := true
			for _, f := range p.Fixed {
				if CompareVersions(p.Ecosystem, version, f) >= 0 {
					below = false
				}
			}
			if below {
				return Match{Component: c, Confirmed: true, Reason: fmt.Sprintf("%s %s %s is older than the fix%s", p.Ecosystem, p.Name, version, fixedIn(p))}, true, true
			}
		}
	}
	return Match{}, false, listed
}

func fixedIn(p Package) string {
	if len(p.Fixed) == 0 {
		return ""
	}
	return " (fixed in " + strings.Join(p.Fixed, ", ") + ")"
}

// classes are the AI-agent vulnerability classes, recognised in advisories without package data. A class picks
// the scenarios in a test plan; it never creates a match on its own.
var classes = []struct {
	id string
	re *regexp.Regexp
}{
	{"prompt-injection", regexp.MustCompile(`(?i)prompt[- ]injection|indirect injection|jailbreak`)},
	{"mcp", regexp.MustCompile(`(?i)\bmcp\b|model context protocol`)},
	{"tool-poisoning", regexp.MustCompile(`(?i)tool (poisoning|description|shadowing)|rug[- ]pull`)},
	{"model-server-rce", regexp.MustCompile(`(?i)(ollama|vllm|triton|litellm|llama\.cpp|text-generation|inference server|model serv).{0,200}(remote code|code execution|\brce\b|command injection|deserializ|path traversal)|(remote code|code execution|\brce\b|deserializ).{0,200}(ollama|vllm|triton|litellm|inference server|model serv)`)},
	{"ssrf", regexp.MustCompile(`(?i)\bssrf\b|server-side request forgery`)},
	{"exfiltration", regexp.MustCompile(`(?i)exfiltrat|data leak|leaks? (secrets?|credentials|api keys?)`)},
}

// Classify returns the AI-agent vulnerability classes the advisory text describes.
func Classify(text string) []string {
	var out []string
	for _, c := range classes {
		if c.re.MatchString(text) {
			out = append(out, c.id)
		}
	}
	return out
}
