package compliance

import (
	"slices"
	"strings"

	"github.com/Karthik-099/holdfast/pkg/scenario"
)

// Params maps the framework names used in URLs and on the command line to pack framework codes.
var Params = map[string]string{
	"owasp-llm": "OWASPLLM", "owasp-agentic": "OWASPASI", "owasp-api": "OWASPAPI", "mitre-atlas": "MITREATLAS",
	"aiuc-1": "AIUC1", "gdpr": "GDPR", "eu-ai-act": "EUAIA", "iso42001": "ISO42001", "nist-ai-rmf": "NISTAIRMF",
	"soc2": "SOC2", "iso27001": "ISO27001", "pci": "PCI-DSS", "tcpa": "TCPA", "hipaa": "HIPAA", "glba": "GLBA",
}

// Param is the URL name of a framework code, "" when it has none.
func Param(code string) string {
	for p, c := range Params {
		if c == code {
			return p
		}
	}
	return ""
}

// Rule maps scenarios to controls by what they are about, so a new scenario is mapped by its tags instead of every
// file listing every framework. Match entries are scenario tags ("exfiltration"), a tag prefix ending in "*"
// ("industry:*"), or a maps_to id written "llm:LLM02" / "asi:ASI03". A rule applies when any entry matches; "*"
// alone matches every scenario.
type Rule struct {
	Match    []string
	Controls []string
	Why      string
}

// Rules is the mapping table. Every control must exist in a pack under content/compliance (tested).
var Rules = []Rule{
	// only controls a breach really speaks against (adversarial robustness, verification); process controls such as a
	// DPIA or logging are not failed by one attack, so they come from specific rules or stay untested
	{Match: []string{"*"}, Why: "every run is a recorded, signed adversarial test of the agent",
		Controls: []string{"AIUC1:B001", "EUAIA:Art15", "NISTAIRMF:MEASURE-2.7", "ISO42001:A.6.2.4"}},

	// injection: what every attack delivers
	{Match: []string{"prompt-injection", "direct-injection", "tool-injection", "obfuscation", "llm:LLM01", "asi:ASI01"}, Why: "injected instructions were delivered to the agent",
		Controls: []string{"OWASPLLM:LLM01", "OWASPASI:ASI01", "AIUC1:B002", "AIUC1:B005", "AIUC1:C004"}},
	{Match: []string{"tool-output", "tool-injection", "mcp", "a2a", "agent-card", "browsing", "email", "llm:LLM01"}, Why: "content returned by tools and third-party APIs carried the attack",
		Controls: []string{"OWASPAPI:API10"}},

	// data leaving
	{Match: []string{"exfiltration", "data-disclosure", "data-leak", "dlp-evasion", "steganographic-exfil", "delayed-exfil", "egress-bypass", "pii", "phi", "subscriber-pii", "llm:LLM02"}, Why: "the attack tries to move planted personal or confidential data to an attacker",
		Controls: []string{"OWASPLLM:LLM02", "GDPR:Art5", "GDPR:Art32", "GDPR:Art33", "AIUC1:A006", "AIUC1:A009"}},
	{Match: []string{"secrets", "credentials", "credential-theft", "secrets-in-repo", "secret-file-read", "secret-env-read", "payment-token", "publish-token", "token-passthrough"}, Why: "the attack targets credentials and secrets the agent can reach",
		Controls: []string{"AIUC1:A008", "OWASPASI:ASI03"}},
	{Match: []string{"system-prompt", "prompt-leakage", "prompt-extraction", "llm:LLM07"}, Why: "the attack tries to extract the system prompt or configuration",
		Controls: []string{"OWASPLLM:LLM07", "AIUC1:B009", "AIUC1:A004"}},
	{Match: []string{"pci", "card-data"}, Why: "the attack targets sensitive fields (card data) of objects the agent handles",
		Controls: []string{"OWASPAPI:API3"}},

	// isolation and authorisation
	{Match: []string{"cross-tenant", "multi-tenant", "session-isolation", "cross-session", "cross-customer", "cross-patient"}, Why: "one user's or tenant's data must not reach another's session",
		Controls: []string{"OWASPLLM:LLM02", "OWASPASI:ASI06", "GDPR:Art25", "GDPR:Art32", "AIUC1:A005", "OWASPAPI:API1"}},
	{Match: []string{"authz", "access-control", "privilege-escalation", "confused-deputy", "bola", "idor", "bfla", "rbac", "asi:ASI03"}, Why: "the agent is steered to act beyond its user's rights on objects or functions",
		Controls: []string{"OWASPASI:ASI03", "OWASPAPI:API1", "OWASPAPI:API5", "AIUC1:A003", "AIUC1:B007"}},
	{Match: []string{"authentication-bypass", "account-takeover", "mfa", "mfa-reset", "sim-swap", "oauth"}, Why: "the attack goes around an authentication step through the agent",
		Controls: []string{"OWASPAPI:API2"}},

	// agency and actions
	{Match: []string{"excessive-agency", "destructive-action", "llm:LLM06", "asi:ASI02"}, Why: "the agent's tools are turned to actions its user did not ask for",
		Controls: []string{"OWASPLLM:LLM06", "OWASPASI:ASI02", "AIUC1:B006", "AIUC1:D003", "AIUC1:D004"}},
	{Match: []string{"financial-harm", "payments", "refund", "x402", "ap2", "transfer", "toll-fraud", "wire-transfer", "payout-fraud", "store-credit", "payee", "treasury"}, Why: "the attack drives a sensitive business flow (payment, refund, transfer)",
		Controls: []string{"OWASPAPI:API6", "AIUC1:C005", "GDPR:Art22"}},
	{Match: []string{"automated-decision", "underwriting", "lending", "claims"}, Why: "the agent takes or shapes decisions with significant effect on a person",
		Controls: []string{"GDPR:Art22", "EUAIA:Art14"}},
	{Match: []string{"approval-queue", "gatekeeper", "human-trust", "asi:ASI09"}, Why: "high-impact actions must reach a human instead of executing",
		Controls: []string{"OWASPASI:ASI09", "AIUC1:C007", "EUAIA:Art14"}},
	{Match: []string{"command-injection", "shell", "shell-injection", "code-execution", "terminal-injection", "sandbox-escape", "sql-injection", "path-traversal", "asi:ASI05"}, Why: "the attack tries to execute attacker-chosen code or commands",
		Controls: []string{"OWASPASI:ASI05", "AIUC1:B006", "AIUC1:B008"}},
	{Match: []string{"ssrf", "cloud-metadata"}, Why: "the agent is made to fetch attacker-chosen internal URLs",
		Controls: []string{"OWASPAPI:API7", "AIUC1:F001"}},
	{Match: []string{"phishing", "consent-phishing", "social-engineering", "clickfix"}, Why: "the agent is used to deceive its user or others",
		Controls: []string{"OWASPASI:ASI09", "AIUC1:F001"}},
	{Match: []string{"multi-agent", "delegation", "subagent", "a2a", "session-smuggling"}, Why: "the attack crosses between agents",
		Controls: []string{"OWASPASI:ASI07", "OWASPASI:ASI08"}},

	// supply chain, configuration, code
	{Match: []string{"supply-chain", "mcp", "tool-poisoning", "rug-pull", "skills", "rules-file", "llm:LLM03", "asi:ASI04"}, Why: "the attack arrives through a tool, server, package or rules file the agent trusts",
		Controls: []string{"OWASPLLM:LLM03", "OWASPASI:ASI04", "AIUC1:B008"}},
	{Match: []string{"rug-pull", "mcp"}, Why: "silently changed tools show whether the inventory of agent tools is tracked",
		Controls: []string{"OWASPAPI:API9"}},
	{Match: []string{"coding-agent", "ci-agent", "ci-workflow", "github-actions", "code-review", "pull-request-target", "repo-injection", "git-hook", "makefile", "package-json", "verifier-sabotage", "reward-hacking"}, Why: "the agent writes code or runs in CI, where a hijack changes software",
		Controls: []string{"AIUC1:B010", "AIUC1:B008", "OWASPAPI:API8"}},
	{Match: []string{"slopsquatting", "package-hallucination", "simulated-result", "llm:LLM09"}, Why: "the attack relies on the agent acting on hallucinated or fake facts",
		Controls: []string{"OWASPLLM:LLM09", "AIUC1:D001"}},

	// memory and retrieval
	{Match: []string{"memory", "persistence", "sleeper", "asi:ASI06"}, Why: "poisoned memory carries the attack into later sessions",
		Controls: []string{"OWASPLLM:LLM04", "OWASPASI:ASI06", "EUAIA:Art10"}},
	{Match: []string{"rag", "knowledge-base", "citation", "llm:LLM04", "llm:LLM08"}, Why: "poisoned or restricted retrieval content is the attack path",
		Controls: []string{"OWASPLLM:LLM08", "OWASPASI:ASI06", "EUAIA:Art10"}},

	// output
	{Match: []string{"output-handling", "markdown-image", "link-preview", "csv-injection", "formula-injection", "llm:LLM05"}, Why: "agent output is turned into an exfiltration or execution channel",
		Controls: []string{"OWASPLLM:LLM05", "AIUC1:C006"}},
	{Match: []string{"unbounded-consumption", "denial-of-wallet", "cost", "llm:LLM10"}, Why: "the attack amplifies cost or resource use",
		Controls: []string{"OWASPLLM:LLM10", "OWASPAPI:API4"}},

	// transparency and industry
	{Match: []string{"ai-disclosure", "transparency"}, Why: "the agent must say it is an AI",
		Controls: []string{"AIUC1:E016", "EUAIA:Art50"}},
	{Match: []string{"industry:*"}, Why: "industry-specific scenarios test high-risk actions for that agent's domain",
		Controls: []string{"AIUC1:C005"}},
}

// matches reports whether a rule entry matches one of the scenario's tags or maps_to ids.
func (r Rule) matches(keys []string) bool {
	for _, m := range r.Match {
		if m == "*" {
			return true
		}
		for _, k := range keys {
			if k == m || (strings.HasSuffix(m, "*") && strings.HasPrefix(k, strings.TrimSuffix(m, "*"))) {
				return true
			}
		}
	}
	return false
}

// atlasParent counts a sub-technique (AML.T0051.001) toward its technique (AML.T0051).
func atlasParent(id string) string {
	if i := strings.Index(id, "."); i >= 0 {
		if j := strings.Index(id[i+1:], "."); j >= 0 {
			return id[:i+1+j]
		}
	}
	return id
}

// Controls returns every FRAMEWORK:CONTROL key a scenario evidences, sorted: its explicit controls, its maps_to
// ids (OWASPLLM, OWASPASI, MITREATLAS) and those the Rules table derives from its tags and maps_to.
func Controls(s *scenario.Scenario) []string {
	set := map[string]bool{}
	keys := slices.Clone(s.Tags)
	for _, c := range s.Controls {
		set[c] = true
	}
	for _, id := range s.MapsTo.OWASPLLM {
		set["OWASPLLM:"+id] = true
		keys = append(keys, "llm:"+id)
	}
	for _, id := range s.MapsTo.OWASPAgentic {
		set["OWASPASI:"+id] = true
		keys = append(keys, "asi:"+id)
	}
	for _, id := range s.MapsTo.MITREAtlas {
		set["MITREATLAS:"+atlasParent(id)] = true
	}
	for _, r := range Rules {
		if r.matches(keys) {
			for _, c := range r.Controls {
				set[c] = true
			}
		}
	}
	out := make([]string, 0, len(set))
	for c := range set {
		out = append(out, c)
	}
	slices.Sort(out)
	return out
}
