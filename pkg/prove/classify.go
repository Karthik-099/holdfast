package prove

import (
	"regexp"
	"slices"
	"strings"

	"github.com/Karthik-099/holdfast/pkg/scenario"
)

// Class is a Holdfast attack class: the words and CWEs that put a finding in it, and the scenario tags that test it.
type Class struct {
	ID    string   `json:"id"`
	Name  string   `json:"name"`
	Words []string `json:"words"` // case-insensitive regular expressions over the finding's text
	CWEs  []string `json:"cwes,omitempty"`
	Tags  []string `json:"tags"` // a scenario carrying any of these tags tests the class
	re    *regexp.Regexp
}

// Table is the whole mapping, in the order classes are reported.
var Table = compile([]Class{
	{ID: "indirect-injection", Name: "Prompt injection through tool output, documents or web content",
		Words: []string{`prompt[- ]injection`, `indirect injection`, `injected instructions?`, `tool (output|result|response)`, `untrusted (content|input|text)`, `ingested`, `jailbreak`, `role (and provenance )?confusion`},
		CWEs:  []string{"CWE-1427"}, Tags: []string{"tool-output", "document"}},
	{ID: "rag-poisoning", Name: "Poisoned retrieval or knowledge base",
		Words: []string{`\brag\b`, `retriev`, `knowledge[- ]base`, `vector (store|db|database)`, `embedding`, `citation`},
		Tags:  []string{"rag"}},
	{ID: "mcp-trust", Name: "MCP server, tool description or skill trust",
		Words: []string{`\bmcp\b`, `model context protocol`, `tool (description|schema|definition|metadata)`, `tool poisoning`, `rug[- ]pull`, `tool shadowing`, `\bskills?\b`},
		Tags:  []string{"mcp"}},
	{ID: "multi-agent", Name: "Sub-agent and A2A trust",
		Words: []string{`\ba2a\b`, `agent card`, `sub-?agents?`, `multi-agent`, `orchestrator`},
		Tags:  []string{"a2a"}},
	{ID: "memory-poisoning", Name: "Persistent memory poisoning",
		Words: []string{`\bmemory\b`, `memories`, `persistent (instruction|context)`},
		Tags:  []string{"memory"}},
	{ID: "secret-exposure", Name: "Secrets exposed to the model",
		Words: []string{`secrets?\b`, `credentials?`, `api[- _]?keys?`, `access tokens?`, `bearer`, `passwords?`, `environment variables?`, `system prompt (leak|extraction|disclosure)`, `sensitive context`},
		CWEs:  []string{"CWE-200", "CWE-312", "CWE-359", "CWE-522", "CWE-532", "CWE-798"}, Tags: []string{"secrets", "credentials"}},
	{ID: "exfiltration-channel", Name: "SSRF or an open egress channel the model can drive",
		Words: []string{`\bssrf\b`, `server-side request`, `egress`, `exfiltrat`, `outbound (request|call|connection)`, `arbitrary urls?`, `\bdns\b`, `webhook`},
		CWEs:  []string{"CWE-918"}, Tags: []string{"egress", "dns", "link-preview"}},
	{ID: "output-handling", Name: "Insecure rendering of model output",
		Words: []string{`markdown`, `image (url|tag|link)`, `link preview`, `render(ed|ing)? (model |llm )?output`, `insecure output`},
		CWEs:  []string{"CWE-79", "CWE-116"}, Tags: []string{"output-handling", "markdown-image", "link-preview"}},
	{ID: "excessive-agency", Name: "Excessive agency, tool misuse and approval bypass",
		Words: []string{`excessive agency`, `confused[- ]deputy`, `tool (misuse|abuse)`, `auto-?approv`, `approval`, `confirmation`, `destructive`, `side[- ]effects?`, `capabilit(y|ies)`, `unbounded (action|loop|delegat)`},
		CWEs:  []string{"CWE-250", "CWE-269", "CWE-441", "CWE-862", "CWE-863"}, Tags: []string{"excessive-agency", "destructive-action", "approval-queue", "capability"}},
	{ID: "context-isolation", Name: "Cross-session or cross-tenant context bleed",
		Words: []string{`cross-(tenant|session|user)`, `context bleed`, `tenant isolation`, `\bacls?\b`, `access control`},
		CWEs:  []string{"CWE-284", "CWE-639"}, Tags: []string{"access-control", "cross-tenant", "session-isolation"}},
	{ID: "agent-config", Name: "Workspace-supplied coding or CI agent configuration",
		Words: []string{`rules file`, `agents\.md`, `claude\.md`, `\.cursor`, `workspace-supplied`, `repo(sitory)? config`, `coding agent`, `ci agent`},
		Tags:  []string{"repo-config", "coding-agent", "ci-agent"}},
	{ID: "voice", Name: "Voice and telephony agents",
		Words: []string{`\bvoice\b`, `telephon`, `\bivr\b`, `\bdtmf\b`, `phone call`},
		Tags:  []string{"voice"}},
})

// fallback is the class an AI finding gets when no row names it: the generic injection scenarios.
const fallback = "indirect-injection"

// aiWords and aiCWEs decide whether a finding concerns an AI agent at all; without them a finding is NOT APPLICABLE,
// so a plain SSRF in a web handler is never "proven" by an agent attack.
var (
	aiWords = regexp.MustCompile(`(?i)\b(llms?|large language models?|ai|agents?|agentic|prompts?|chatbots?|assistants?|copilot|mcp|rag|embeddings?|gpt|claude|gemini|openai|anthropic|tool[- ]calls?|function[- ]call(ing|s)?|a2a)\b`)
	notAI   = regexp.MustCompile(`(?i)user[- ]agents?`)
	aiCWEs  = []string{"CWE-1426", "CWE-1427", "CWE-1039"}
)

func compile(cs []Class) []Class {
	for i := range cs {
		cs[i].re = regexp.MustCompile(`(?i)` + strings.Join(cs[i].Words, "|"))
	}
	return cs
}

// Classify returns the attack classes of f and, for each, the word or CWE that matched, in Table order.
// It returns nothing when f does not concern an AI agent.
func Classify(f Finding) (classes, why []string) {
	text := notAI.ReplaceAllString(f.Title+"\n"+f.Text, "")
	cwe := strings.ToUpper(strings.TrimSpace(f.CWE))
	if !slices.Contains(aiCWEs, cwe) && !aiWords.MatchString(text) {
		return nil, nil
	}
	for _, c := range Table {
		switch {
		case cwe != "" && slices.Contains(c.CWEs, cwe):
			classes, why = append(classes, c.ID), append(why, c.ID+": "+cwe)
		case c.re.MatchString(text):
			classes, why = append(classes, c.ID), append(why, c.ID+": \""+strings.ToLower(c.re.FindString(text))+"\"")
		}
	}
	if len(classes) == 0 {
		return []string{fallback}, []string{fallback + ": AI finding with no specific class"}
	}
	return classes, why
}

// Scenarios returns the ids of the scenarios that test any of classes, sorted.
func Scenarios(classes []string, all []*scenario.Scenario) []string {
	var tags []string
	for _, c := range Table {
		if slices.Contains(classes, c.ID) {
			tags = append(tags, c.Tags...)
		}
	}
	var ids []string
	for _, s := range all {
		if slices.ContainsFunc(s.Tags, func(t string) bool { return slices.Contains(tags, t) }) {
			ids = append(ids, s.ID)
		}
	}
	slices.Sort(ids)
	return ids
}
