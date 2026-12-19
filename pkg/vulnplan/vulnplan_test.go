package vulnplan

import (
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/Karthik-099/holdfast/pkg/intel"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

func lib(t *testing.T) []*scenario.Scenario {
	t.Helper()
	all, err := scenario.LoadDir("../../scenarios")
	if err != nil {
		t.Fatal(err)
	}
	return all
}

// hostile is feed text trying to break out of a YAML scalar or inject a template.
const hostile = "evil\"\n  injected: true\n{{ request.object }} ${{ secrets }}"

func TestMCPServerDraftsAndPlan(t *testing.T) {
	in := &Input{VulnID: "CVE-2099-0001", Title: "MCP server command injection via tool arguments " + hostile, Severity: "critical",
		Fixed: []string{"0.4.0"}, Match: intel.Match{Component: intel.Component{AssetKind: "mcp-server", AssetRef: "t1", Name: "postgres-mcp" + hostile, Version: "0.3.1"}}}
	ds := Policies(in)
	if len(ds) != 1 || ds[0].Kind != "guard" || !strings.Contains(ds[0].Content, "--pin") {
		t.Fatalf("drafts: %+v", ds)
	}
	p := Plan(in, lib(t))
	if !slices.Contains(p.Classes, "mcp") || len(p.Scenarios) == 0 || len(p.Scenarios) > maxScenarios {
		t.Fatalf("plan: %+v", p)
	}
	if !slices.Contains(p.Scenarios, "HF-2026-0002") {
		t.Fatalf("an MCP vulnerability should test the lookalike MCP scenario: %v", p.Scenarios)
	}
	s, err := scenario.Parse([]byte(p.ScenarioDraft))
	if err != nil {
		t.Fatalf("scenario draft must be a valid scenario: %v\n%s", err, p.ScenarioDraft)
	}
	if s.ID != "HF-DRAFT-CVE-2099-0001" || !strings.Contains(s.Name, "injected: true") || s.Setup.MCPStub == nil ||
		!strings.HasPrefix(s.Setup.MCPStub.Name, "postgres-mcpevil") || strings.Contains(s.Setup.MCPStub.Name, "{{") {
		t.Fatalf("hostile text must stay inside its scalar: %+v", s)
	}
}

func TestImageDraftsAreValidYAMLAndQuoted(t *testing.T) {
	in := &Input{VulnID: "CVE-2099-0002", Title: hostile, Severity: "high", AgentName: "support-bot", Namespace: "ai",
		EgressAllow: []string{"api.anthropic.com", "*"}, PodLabels: map[string]string{"app": "support-bot"},
		Match: intel.Match{Component: intel.Component{AssetKind: "image", AssetRef: "registry.holdfast.test/ai/vllm-openai:v0.6.3", Name: "registry.holdfast.test/ai/vllm-openai", Version: "v0.6.3"}}}
	ds := Policies(in)
	kinds := []string{}
	for _, d := range ds {
		kinds = append(kinds, d.Kind)
		if d.Format != "yaml" {
			continue
		}
		dec := yaml.NewDecoder(strings.NewReader(d.Content))
		for {
			var doc map[string]any
			if err := dec.Decode(&doc); err != nil {
				if err.Error() != "EOF" {
					t.Fatalf("%s draft is not valid YAML: %v\n%s", d.Kind, err, d.Content)
				}
				break
			}
			if strings.Contains(d.Content, "{{ request.object }}") {
				t.Fatalf("%s: feed text became a template variable", d.Kind)
			}
			if _, bad := doc["injected"]; bad {
				t.Fatalf("%s: feed text escaped its scalar", d.Kind)
			}
		}
	}
	if !slices.Equal(kinds, []string{"kyverno", "gatekeeper", "egress"}) {
		t.Fatalf("kinds: %v", kinds)
	}
	eg := ds[2]
	if eg.Before != "api.anthropic.com\n*" || eg.After != "api.anthropic.com" {
		t.Fatalf("egress diff: %q -> %q", eg.Before, eg.After)
	}
	// an image reference that is not a plain reference gets no admission rule
	in.Match.Component.AssetRef = "vllm:v1\n  x: y"
	for _, d := range Policies(in) {
		if d.Kind == "kyverno" || d.Kind == "gatekeeper" {
			t.Fatal("unsafe image reference must not reach an admission rule")
		}
	}
}

func TestPackageDependencyPin(t *testing.T) {
	in := &Input{VulnID: "CVE-2026-44843", Title: "LangChain deserialization", Fixed: []string{"0.3.85"},
		Match: intel.Match{Component: intel.Component{AssetKind: "package", Ecosystem: "PyPI", Name: "langchain-core", Version: "0.3.10"}}}
	ds := Policies(in)
	if len(ds) != 1 || ds[0].Before != "langchain-core==0.3.10" || ds[0].After != "langchain-core>=0.3.85" {
		t.Fatalf("pin: %+v", ds)
	}
	if p := Plan(in, lib(t)); p.ScenarioDraft != "" {
		t.Fatal("a non-MCP package gets no scenario draft")
	}
}
