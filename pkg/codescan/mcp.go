package codescan

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/Karthik-099/holdfast/pkg/workspace"
)

// ---- MCP client configs ----

var mcpConfigNames = map[string]bool{"mcp.json": true, ".mcp.json": true, "claude_desktop_config.json": true, "mcp_config.json": true,
	"cline_mcp_settings.json": true, "mcp_settings.json": true}

// broadRoots are filesystem-server roots that hand the agent the whole machine or a whole home directory.
var broadRoots = map[string]bool{"/": true, "~": true, "~/": true, "$HOME": true, "${HOME}": true, "${env:HOME}": true, "/home": true,
	"/Users": true, "/root": true, `C:\`: true, `C:/`: true, "C:": true, "%USERPROFILE%": true, "${userHome}": true, "/etc": true, "/var": true}

func analyzeMCP(b []byte) []hit {
	var cfg struct {
		MCPServers map[string]json.RawMessage `json:"mcpServers"`
		Servers    map[string]json.RawMessage `json:"servers"`
	}
	if json.Unmarshal(b, &cfg) != nil {
		return nil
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
	lines := serverLines(b)
	var out []hit
	for _, name := range names {
		var s struct {
			Command string   `json:"command"`
			Args    []string `json:"args"`
		}
		if json.Unmarshal(all[name], &s) != nil {
			continue
		}
		line := lines[name]
		if pkg, ok := workspace.Unpinned(s.Command, s.Args); ok {
			out = append(out, hit{rule: "code/mcp-unpinned-package", line: line, msg: fmt.Sprintf("server %s fetches %s at whatever version is latest", quote(name), quote(pkg))})
		}
		fsServer := strings.Contains(s.Command, "server-filesystem") || strings.Contains(s.Command, "mcp-server-filesystem")
		for _, a := range s.Args {
			if strings.Contains(a, "server-filesystem") || strings.Contains(a, "mcp-server-filesystem") {
				fsServer = true
				continue
			}
			norm := a
			if len(norm) > 1 {
				norm = strings.TrimRight(norm, `/\`)
			}
			if fsServer && (broadRoots[a] || broadRoots[norm]) {
				out = append(out, hit{rule: "code/mcp-broad-filesystem", line: line, msg: fmt.Sprintf("server %s gives the agent filesystem access to %s", quote(name), quote(a))})
			}
		}
	}
	return out
}

// serverLines maps each key under the top-level "mcpServers" or "servers" object to its 1-based line, in one
// pass over the tokens (searching the text per server is quadratic on a big config).
func serverLines(b []byte) map[string]int {
	var nl []int
	for i, c := range b {
		if c == '\n' {
			nl = append(nl, i)
		}
	}
	type frame struct{ obj, wantKey bool }
	var st []frame
	top := ""
	res := map[string]int{}
	dec := json.NewDecoder(bytes.NewReader(b))
	for {
		t, err := dec.Token()
		if err != nil {
			return res
		}
		n := len(st)
		if k, ok := t.(string); ok && n > 0 && st[n-1].wantKey {
			st[n-1].wantKey = false
			if n == 1 {
				top = k
			} else if _, seen := res[k]; n == 2 && !seen && (strings.EqualFold(top, "mcpServers") || strings.EqualFold(top, "servers")) {
				res[k] = sort.SearchInts(nl, int(dec.InputOffset())) + 1
			}
			continue
		}
		switch t {
		case json.Delim('{'):
			st = append(st, frame{obj: true, wantKey: true})
			continue
		case json.Delim('['):
			st = append(st, frame{})
			continue
		case json.Delim('}'), json.Delim(']'):
			st = st[:n-1]
		}
		if n = len(st); n > 0 && st[n-1].obj {
			st[n-1].wantKey = true
		}
	}
}

// quote renders a repo-controlled string inside a message: Go-quoted (no newlines or control characters reach
// a report or PR comment) and clipped to 80 characters.
func quote(s string) string {
	if r := []rune(s); len(r) > 80 {
		s = string(r[:80]) + "…"
	}
	return strconv.Quote(s)
}

// ---- HTML templates: {{ answer | safe }} ----

// modelish names a template variable that by its name holds model output. Narrow on purpose: "response" or
// "content" alone would flag ordinary templates.
var modelish = regexp.MustCompile(`(?i)^(answer|completion|llm_\w+|\w+_llm|gpt_\w+|assistant\w*|ai_\w+|bot_\w+|chatbot\w*|reply|generated\w*|model_output|\w*_answer|\w*_completion)$`)
var safeFilter = regexp.MustCompile(`\{\{\s*([A-Za-z_][\w.]*)\s*\|\s*safe\s*\}\}`)

func analyzeTemplate(src string) []hit {
	var out []hit
	for i, line := range strings.Split(src, "\n") {
		for _, m := range safeFilter.FindAllStringSubmatch(line, -1) {
			parts := strings.Split(m[1], ".")
			if modelish.MatchString(parts[0]) || modelish.MatchString(parts[len(parts)-1]) {
				out = append(out, hit{rule: "code/llm-output-html", line: i + 1, sev: "medium",
					msg: fmt.Sprintf("template renders %s with |safe, turning off escaping for what looks like model output", m[1])})
			}
		}
	}
	return out
}

// ---- --diff: only findings on changed lines ----

// refRe is what --diff accepts: branch, tag, remote ref, SHA, HEAD~N. No leading dash, no spaces, no "..".
var refRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._/~^-]{0,199}$`)

// ChangedLines runs `git diff -U0 <base> --` in dir and returns the added or changed line numbers per file, as
// slash paths relative to dir. A file mapped to an empty set was changed with no added lines (deletions only).
func ChangedLines(dir, base string) (map[string]map[int]bool, error) {
	if !refRe.MatchString(base) || strings.Contains(base, "..") {
		return nil, fmt.Errorf("--diff %q is not a plain git ref (branch, tag, SHA or HEAD~N)", base)
	}
	// fixed arguments only; the ref goes before "--" so it can only name a revision. --no-ext-diff and
	// --no-textconv keep repository attributes from choosing a program to run. The explicit prefixes override
	// diff.noprefix / diff.mnemonicPrefix in the user's config, which parseDiff would otherwise not recognise.
	cmd := exec.CommandContext(context.Background(), "git", //nolint:gosec // G204: fixed program and flags; base is checked to be a plain ref above
		"-c", "core.fsmonitor=false", "diff", "-U0", "--no-color", "--src-prefix=a/", "--dst-prefix=b/", "--no-ext-diff", "--no-textconv", "--relative", base, "--")
	cmd.Dir = dir
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git diff %s: %w: %s", base, err, strings.TrimSpace(stderr.String()))
	}
	return parseDiff(out), nil
}

var hunkRe = regexp.MustCompile(`^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@`)

func parseDiff(b []byte) map[string]map[int]bool {
	res := map[string]map[int]bool{}
	var cur map[int]bool
	for _, line := range strings.Split(string(b), "\n") {
		switch {
		case strings.HasPrefix(line, "+++ "):
			name := strings.TrimPrefix(line, "+++ ")
			if name == "/dev/null" {
				cur = nil
				continue
			}
			name = strings.TrimPrefix(name, "b/")
			if u, err := strconv.Unquote(name); err == nil && strings.HasPrefix(name, `"`) { // git quotes unusual names
				name = strings.TrimPrefix(u, "b/")
			}
			cur = map[int]bool{}
			res[name] = cur
		case strings.HasPrefix(line, "@@") && cur != nil:
			m := hunkRe.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			start, _ := strconv.Atoi(m[1])
			n := 1
			if m[2] != "" {
				n, _ = strconv.Atoi(m[2])
			}
			for i := start; i < start+n && i-start < 1<<20; i++ {
				cur[i] = true
			}
		}
	}
	return res
}

// FilterChanged keeps findings on changed lines. A finding with no line is kept when its file changed at all.
func FilterChanged(fs []workspace.Finding, changed map[string]map[int]bool) []workspace.Finding {
	var out []workspace.Finding
	for _, f := range fs {
		lines, ok := changed[strings.TrimPrefix(f.File, "./")]
		if ok && (f.Line == 0 || lines[f.Line]) {
			out = append(out, f)
		}
	}
	return out
}
