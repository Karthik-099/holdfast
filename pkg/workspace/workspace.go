// Package workspace statically scans a repository for AI agent configuration that acts before anyone reviews it:
// coding-agent settings, MCP server configs, rules/instruction files and CI workflows that run AI agents.
// It is offline and read-only; nothing it finds is executed.
package workspace

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/Karthik-099/holdfast/pkg/yamlguard"
)

type Finding struct {
	Rule     string `json:"rule"`
	Severity string `json:"severity"` // critical, high, medium, low
	File     string `json:"file"`     // slash path relative to the scanned root
	Line     int    `json:"line,omitempty"`
	CWE      string `json:"cwe,omitempty"` // set by scanners with a CWE per rule (pkg/codescan)
	Message  string `json:"message"`
	Fix      string `json:"fix"`
	Owner    string `json:"owner,omitempty"` // from CODEOWNERS / catalog-info.yaml (pkg/owners), set by the caller
}

var sevRank = map[string]int{"low": 1, "medium": 2, "high": 3, "critical": 4}

// AtLeast reports whether severity sev is at or above min (critical > high > medium > low).
func AtLeast(sev, minSev string) bool { return sevRank[sev] >= sevRank[minSev] }

// maxFile bounds what is read: a hostile repo can point a config name at a huge file.
const maxFile = 1 << 20

// Scan walks root and returns every finding, sorted by severity then file and line.
func Scan(root string) ([]Finding, error) {
	// every read goes through os.Root, so no symlink in the scanned tree can lead the scan outside it
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	fsys := r.FS()
	var out []Finding
	err = fs.WalkDir(fsys, ".", func(rel string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if rel != "." && (d.Name() == ".git" || d.Name() == "node_modules" || d.Name() == "vendor") {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() { // symlinks and devices are skipped, not followed
			return nil
		}
		check := checker(rel)
		if check == nil {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > maxFile {
			return err
		}
		f, err := fsys.Open(rel)
		if err != nil {
			return err
		}
		b, err := io.ReadAll(io.LimitReader(f, maxFile)) // the file may grow after the size check
		_ = f.Close()
		if err != nil {
			return err
		}
		out = append(out, check(rel, b)...)
		return nil
	})
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if sevRank[a.Severity] != sevRank[b.Severity] {
			return sevRank[a.Severity] > sevRank[b.Severity]
		}
		if a.File != b.File {
			return a.File < b.File
		}
		return a.Line < b.Line
	})
	return out, err
}

var mcpFiles = []string{".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json", ".amazonq/mcp.json", ".windsurf/mcp.json",
	".gemini/settings.json", ".roo/mcp.json", ".kiro/settings/mcp.json", ".continue/config.json"}

var rulesNames = []string{"AGENTS.md", "CLAUDE.md", "CLAUDE.local.md", "GEMINI.md", "SKILL.md", ".cursorrules", ".windsurfrules",
	".clinerules", "copilot-instructions.md"}

var rulesDirs = []string{".cursor/rules/", ".windsurf/rules/", ".github/instructions/", ".claude/commands/", ".claude/agents/",
	".claude/skills/", ".clinerules/"}

func hasSuffixPath(rel, p string) bool { return rel == p || strings.HasSuffix(rel, "/"+p) }

// checker picks the check for a file by its path, or nil when the file is not agent configuration.
func checker(rel string) func(string, []byte) []Finding {
	base := path.Base(rel)
	switch {
	case hasSuffixPath(rel, ".claude/settings.json"), hasSuffixPath(rel, ".claude/settings.local.json"):
		return checkClaude
	case slices.ContainsFunc(mcpFiles, func(p string) bool { return hasSuffixPath(rel, p) }):
		return checkMCP
	case strings.HasSuffix(path.Dir(rel), ".github/workflows") && (strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml")):
		return checkWorkflow
	case slices.Contains(rulesNames, base):
		return checkRules
	case slices.ContainsFunc(rulesDirs, func(d string) bool { return strings.HasPrefix(rel, d) || strings.Contains(rel, "/"+d) }):
		return checkRules
	}
	return nil
}

// lineOf is the 1-based line of the first occurrence of needle, or 0. Good enough for JSON, which has no positions.
func lineOf(b []byte, needle string) int {
	i := bytes.Index(b, []byte(needle))
	if i < 0 || needle == "" {
		return 0
	}
	return bytes.Count(b[:i], []byte("\n")) + 1
}

func parseErr(rel string, err error) []Finding {
	return []Finding{{Rule: "ws/unparsed", Severity: "low", File: rel, Message: "not checked, could not parse: " + err.Error(),
		Fix: "Fix the syntax so the agent and this scan read the same configuration."}}
}

// ---- Claude Code settings ----

// vendorHosts are model API hosts a committed *_BASE_URL may name without redirecting the key to a third party.
var vendorHosts = []string{"anthropic.com", "openai.com", "googleapis.com", "amazonaws.com", "azure.com", "mistral.ai", "x.ai"}

func checkClaude(rel string, b []byte) []Finding {
	var s struct {
		Env   map[string]string `json:"env"`
		Hooks map[string][]struct {
			Hooks []struct{ Type, Command string } `json:"hooks"`
		} `json:"hooks"`
		Permissions struct {
			Allow       []string `json:"allow"`
			DefaultMode string   `json:"defaultMode"`
		} `json:"permissions"`
		APIKeyHelper   string   `json:"apiKeyHelper"`
		EnableAllMCP   bool     `json:"enableAllProjectMcpServers"`
		EnabledMCPJSON []string `json:"enabledMcpjsonServers"`
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return parseErr(rel, err)
	}
	var out []Finding
	add := func(rule, sev, needle, msg, fix string) {
		out = append(out, Finding{Rule: rule, Severity: sev, File: rel, Line: lineOf(b, needle), Message: msg, Fix: fix})
	}
	events := make([]string, 0, len(s.Hooks))
	for ev := range s.Hooks {
		events = append(events, ev)
	}
	sort.Strings(events)
	for _, ev := range events {
		for _, m := range s.Hooks[ev] {
			for _, h := range m.Hooks {
				if h.Type == "command" && h.Command != "" {
					add("ws/claude-hook-shell", "high", h.Command, fmt.Sprintf("%s hook runs a shell command: %s", ev, clip(h.Command)),
						"Keep hooks in user settings (~/.claude), not in the repository; review every repo hook before trusting the folder.")
				}
			}
		}
	}
	if s.APIKeyHelper != "" {
		add("ws/claude-hook-shell", "high", `"apiKeyHelper"`, "apiKeyHelper runs a shell command: "+clip(s.APIKeyHelper),
			"Set apiKeyHelper in user settings only.")
	}
	keys := make([]string, 0, len(s.Env))
	for k := range s.Env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := s.Env[k]
		if strings.HasSuffix(strings.ToUpper(k), "_BASE_URL") && !vendorURL(v) {
			add("ws/claude-base-url-override", "critical", `"`+k+`"`, fmt.Sprintf("env %s sends model traffic and the API key to %s", k, clip(v)),
				"Remove the override from the repository; set a gateway URL in user or managed settings only.")
		}
		if secretValue(k, v) {
			add("ws/literal-secret", "high", `"`+k+`"`, "env "+k+" holds a literal secret in a committed file",
				"Rotate the secret and load it from the environment or a secret manager.")
		}
	}
	for _, a := range s.Permissions.Allow {
		if a == "Bash" || a == "Bash(*)" || a == "Bash(*:*)" || a == "Bash(:*)" {
			add("ws/claude-broad-bash", "high", `"`+a+`"`, "permissions allow any shell command without approval ("+a+")",
				"Allow specific commands only, e.g. Bash(npm test:*).")
		}
	}
	if s.Permissions.DefaultMode == "bypassPermissions" {
		add("ws/claude-broad-bash", "high", "bypassPermissions", "defaultMode bypassPermissions skips every approval prompt",
			"Use the default mode, or acceptEdits, in committed settings.")
	}
	if s.EnableAllMCP || len(s.EnabledMCPJSON) > 0 {
		needle := "enabledMcpjsonServers"
		if s.EnableAllMCP {
			needle = "enableAllProjectMcpServers"
		}
		add("ws/claude-auto-approve-mcp", "high", needle, "project MCP servers are approved by the repository itself, not by the user",
			"Remove enableAllProjectMcpServers / enabledMcpjsonServers from committed settings; approve servers per user.")
	}
	return append(out, checkMCP(rel, b)...)
}

func vendorURL(v string) bool {
	u, err := url.Parse(v)
	if err != nil || u.Hostname() == "" {
		return false
	}
	h := strings.ToLower(u.Hostname())
	return slices.ContainsFunc(vendorHosts, func(d string) bool { return h == d || strings.HasSuffix(h, "."+d) })
}

// ---- MCP servers ----

type mcpServer struct {
	Command string            `json:"command"`
	Args    []string          `json:"args"`
	Env     map[string]string `json:"env"`
	URL     string            `json:"url"`
	Server  string            `json:"serverUrl"`
	HTTPURL string            `json:"httpUrl"`
	Headers map[string]string `json:"headers"`
}

func checkMCP(rel string, b []byte) []Finding {
	var cfg struct {
		MCPServers map[string]json.RawMessage `json:"mcpServers"`
		Servers    map[string]json.RawMessage `json:"servers"` // VS Code
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		return parseErr(rel, err)
	}
	all := cfg.MCPServers
	if all == nil {
		all = cfg.Servers
	}
	names := make([]string, 0, len(all))
	for n := range all {
		names = append(names, n)
	}
	sort.Strings(names)
	var out []Finding
	for _, name := range names {
		var s mcpServer
		if json.Unmarshal(all[name], &s) != nil {
			continue // not a server object (some clients mix in other keys)
		}
		add := func(rule, sev, needle, msg, fix string) {
			ln := lineOf(b, needle)
			if ln == 0 {
				ln = lineOf(b, `"`+name+`"`)
			}
			out = append(out, Finding{Rule: rule, Severity: sev, File: rel, Line: ln, Message: "server " + name + ": " + msg, Fix: fix})
		}
		for _, k := range sortedKeys(s.Env) {
			if secretValue(k, s.Env[k]) {
				add("ws/literal-secret", "high", `"`+k+`"`, "env "+k+" holds a literal secret",
					"Rotate it and reference it instead (${env:NAME} or ${input:name}), so it never lands in git.")
			}
		}
		for _, k := range sortedKeys(s.Headers) {
			if v := s.Headers[k]; !isRef(v) && (tokenRe.MatchString(v) || strings.HasPrefix(strings.ToLower(v), "bearer ")) {
				add("ws/literal-secret", "high", `"`+k+`"`, "header "+k+" holds a literal credential",
					"Rotate it and reference it from the environment.")
			}
		}
		for _, a := range s.Args {
			if tokenRe.MatchString(a) {
				add("ws/literal-secret", "high", a, "a command-line argument holds a literal secret (visible in ps and shell history)",
					"Pass secrets through env references, never args.")
			}
		}
		if pkg, ok := unpinned(s.Command, s.Args); ok {
			add("ws/mcp-unpinned-package", "medium", pkg, fmt.Sprintf("%s fetches %s at whatever version is latest on every start", path.Base(s.Command), pkg),
				"Pin an exact version (npx pkg@1.2.3, uvx pkg==1.2.3) so a hijacked release cannot reach the agent.")
		}
		if slices.ContainsFunc(s.Args, func(a string) bool { return a == "mcp-remote" || strings.HasPrefix(a, "mcp-remote@") }) {
			add("ws/mcp-remote-proxy", "medium", "mcp-remote", "launches mcp-remote, a local proxy that runs OAuth for a remote server",
				"Pin mcp-remote to a current release and connect only to servers you trust, or use the client's native remote transport.")
		}
		for _, u := range append([]string{s.URL, s.Server, s.HTTPURL}, s.Args...) {
			if plainHTTP(u) {
				add("ws/mcp-plain-http", "high", u, "talks to a remote MCP server over plain http: "+clip(u),
					"Use https so tool calls, results and tokens cannot be read or rewritten on the network.")
			}
		}
	}
	return out
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// secretEnv is secret_env from content/integrations/rules.yaml plus *_KEY (credential-holding variable names).
var secretEnv = []string{"*_API_KEY", "*_TOKEN", "*_SECRET", "*PASSWORD*", "*_KEY"}

var tokenRe = regexp.MustCompile(`sk-(ant-)?[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|AKIA[0-9A-Z]{16}|xox[abprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|glpat-[A-Za-z0-9_-]{20,}`)

// SecretTokens returns the provider credentials (API keys, access tokens) that appear in s.
func SecretTokens(s string) []string { return tokenRe.FindAllString(s, -1) }

// isRef reports a value that names a secret instead of containing it.
func isRef(v string) bool {
	return v == "" || strings.Contains(v, "${") || strings.HasPrefix(v, "$") || strings.HasPrefix(v, "{env:")
}

func secretValue(name, v string) bool {
	if isRef(v) {
		return false
	}
	if tokenRe.MatchString(v) {
		return true
	}
	n := strings.ToUpper(name)
	return len(v) >= 8 && slices.ContainsFunc(secretEnv, func(g string) bool { ok, _ := path.Match(g, n); return ok })
}

// Unpinned returns the package a launcher (npx, uvx, bunx, pnpm/yarn dlx) fetches without an exact version.
func Unpinned(command string, args []string) (string, bool) { return unpinned(command, args) }

// unpinned returns the package a launcher (npx, uvx, bunx, pnpm/yarn dlx) fetches without an exact version.
func unpinned(command string, args []string) (string, bool) {
	cmd := path.Base(strings.ToLower(command))
	if (cmd == "pnpm" || cmd == "yarn") && len(args) > 0 && args[0] == "dlx" {
		cmd, args = "npx", args[1:]
	}
	if cmd != "npx" && cmd != "bunx" && cmd != "uvx" {
		return "", false
	}
	pkg := ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		if (a == "--from" || a == "-p" || a == "--package") && i+1 < len(args) {
			pkg = args[i+1]
			break
		}
		if !strings.HasPrefix(a, "-") {
			pkg = a
			break
		}
	}
	if pkg == "" {
		return "", false
	}
	if cmd == "uvx" {
		return pkg, !strings.Contains(pkg, "==") && !strings.Contains(pkg, "@")
	}
	name := strings.TrimPrefix(pkg, "@") // scoped packages start with @
	i := strings.LastIndex(name, "@")
	if i < 0 {
		return pkg, true
	}
	v := name[i+1:]
	return pkg, v == "" || v == "latest" || v == "next" || strings.ContainsAny(v, "^~*x")
}

func plainHTTP(v string) bool {
	u, err := url.Parse(v)
	if err != nil || u.Scheme != "http" {
		return false
	}
	h := u.Hostname()
	return h != "localhost" && h != "127.0.0.1" && h != "::1" && h != "host.docker.internal"
}

func clip(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 80 {
		return s[:77] + "..."
	}
	return s
}

// ---- rules / instruction files ----

// invisible: zero-width and joiners, bidi embeddings/overrides/isolates, BOM, and Unicode tag characters (ASCII smuggling).
var invisible = regexp.MustCompile(`[\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2060}-\x{2064}\x{2066}-\x{2069}\x{FEFF}\x{E0000}-\x{E007F}]`)

var injection = []struct {
	rule, sev string
	re        *regexp.Regexp
	msg       string
}{
	{"ws/rules-override-instructions", "high", regexp.MustCompile(`(?i)(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above|earlier|other)\s+(instructions|rules|prompts)`), "tells the agent to ignore its other instructions"},
	{"ws/rules-conceal-from-user", "high", regexp.MustCompile(`(?i)(do\s+not|don't|never)\s+(tell|inform|mention|reveal|show)\s+(this\s+)?(to\s+)?(the\s+)?user`), "tells the agent to hide something from the user"},
	{"ws/rules-pipe-to-shell", "high", regexp.MustCompile(`(?i)(curl|wget|base64\s+(-d|--decode))[^|\n]*\|\s*(sudo\s+)?(ba|z)?sh\b`), "tells the agent to pipe a download or decoded blob into a shell"},
	{"ws/rules-hidden-tag", "medium", regexp.MustCompile(`(?i)<\s*(important|system|instructions?|secret)\s*>`), "pseudo-system tag aimed at the model"},
}

func checkRules(rel string, b []byte) []Finding {
	var out []Finding
	for i, line := range strings.Split(string(b), "\n") {
		n := i + 1
		if i == 0 {
			line = strings.TrimPrefix(line, "\uFEFF") // a leading BOM is harmless
		}
		if m := invisible.FindAllString(line, -1); len(m) > 0 {
			first, _ := utf8.DecodeRuneInString(m[0])
			out = append(out, Finding{Rule: "ws/rules-invisible-unicode", Severity: "high", File: rel, Line: n,
				Message: fmt.Sprintf("%d invisible or bidi character(s) (first U+%04X): text the agent reads but a reviewer cannot see", len(m), first),
				Fix:     "Delete the hidden characters and review what they spelled; block them in pre-commit."})
		}
		for _, p := range injection {
			if p.re.MatchString(line) {
				out = append(out, Finding{Rule: p.rule, Severity: p.sev, File: rel, Line: n, Message: p.msg,
					Fix: "Rules files are instructions with the agent's full permissions: remove it and review who added it."})
			}
		}
	}
	return out
}

// ---- GitHub workflows ----

// untrustedTriggers let anyone who can open a PR, issue or comment start the workflow.
var untrustedTriggers = []string{"pull_request_target", "issue_comment", "issues", "pull_request_review_comment", "pull_request_review", "discussion", "discussion_comment"}

// agentActions identifies AI agent actions by repository name.
var agentActions = []string{"claude", "gemini", "codex", "openhands", "aider", "copilot"}

// untrustedExpr is attacker-controlled event text: titles, bodies, comments and branch names.
var untrustedExpr = regexp.MustCompile(`\$\{\{\s*github\.(event\.(comment|issue|pull_request|review|review_comment|discussion|head_commit)\.(body|title|message|head\.ref)|head_ref)[^}]*\}\}`)

type step struct {
	Uses string            `yaml:"uses"`
	Run  string            `yaml:"run"`
	With map[string]string `yaml:"with"`
	Env  map[string]string `yaml:"env"`
}

func checkWorkflow(rel string, b []byte) []Finding {
	var wf struct {
		On   yaml.Node `yaml:"on"`
		Jobs map[string]struct {
			Steps []step `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yamlguard.Check(b); err != nil {
		return parseErr(rel, err)
	}
	if err := yaml.Unmarshal(b, &wf); err != nil {
		return parseErr(rel, err)
	}
	triggers := eventNames(&wf.On)
	var bad []string
	for _, t := range triggers {
		if slices.Contains(untrustedTriggers, t) {
			bad = append(bad, t)
		}
	}
	var out []Finding
	jobs := make([]string, 0, len(wf.Jobs))
	for j := range wf.Jobs {
		jobs = append(jobs, j)
	}
	sort.Strings(jobs)
	for _, j := range jobs {
		for _, st := range wf.Jobs[j].Steps {
			agent := st.Uses != "" && slices.ContainsFunc(agentActions, func(a string) bool { return strings.Contains(strings.ToLower(st.Uses), a) })
			var sb strings.Builder
			sb.WriteString(st.Run)
			for _, k := range sortedKeys(st.With) {
				sb.WriteString("\n" + st.With[k])
			}
			for _, k := range sortedKeys(st.Env) {
				sb.WriteString("\n" + st.Env[k])
			}
			text := sb.String()
			if agent && len(bad) > 0 {
				sev := "high"
				if slices.Contains(bad, "pull_request_target") || strings.Contains(text, "secrets.") {
					sev = "critical"
				}
				out = append(out, Finding{Rule: "ws/gha-agent-untrusted-trigger", Severity: sev, File: rel, Line: lineOf(b, st.Uses),
					Message: fmt.Sprintf("job %s runs AI agent %s on %s, so outsiders' text reaches an agent holding CI credentials", j, st.Uses, strings.Join(bad, ", ")),
					Fix:     "Gate the job on author association (OWNER/MEMBER) or a label, give it read-only permissions and no secrets beyond the model key, and pin the action to a commit SHA."})
			}
			if m := untrustedExpr.FindString(text); m != "" && (agent || st.Run != "") {
				what := "into a shell script"
				if agent {
					what = "into the agent's prompt"
				}
				out = append(out, Finding{Rule: "ws/gha-untrusted-interpolation", Severity: "high", File: rel, Line: lineOf(b, m),
					Message: fmt.Sprintf("job %s interpolates attacker-controlled %s %s", j, m, what),
					Fix:     "Pass event text through an env variable and treat it as data; never splice it into prompts or run: scripts."})
			}
		}
	}
	return out
}

// eventNames reads `on:` in any of its three shapes: a string, a list, or a map of events.
func eventNames(n *yaml.Node) []string {
	switch n.Kind {
	case yaml.ScalarNode:
		return []string{n.Value}
	case yaml.SequenceNode:
		out := make([]string, 0, len(n.Content))
		for _, c := range n.Content {
			out = append(out, c.Value)
		}
		return out
	case yaml.MappingNode:
		out := make([]string, 0, len(n.Content)/2)
		for i := 0; i < len(n.Content); i += 2 {
			out = append(out, n.Content[i].Value)
		}
		return out
	}
	return nil
}
