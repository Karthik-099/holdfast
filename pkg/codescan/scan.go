// Package codescan statically scans Python, TypeScript/JavaScript and Go source for LLM and agent security
// risks: model output reaching eval, a shell, SQL or HTML; agent tools with shell, file or network reach;
// secrets or user text in prompts; unsafe model loading; unbounded agent loops; disabled TLS; and MCP configs.
//
// The rules are fixed and the analysis is deterministic: the same code always gives the same findings. Taint is
// tracked inside one function (plus helpers in the same file that return model output). The scanner prefers
// missing a finding over a noisy one. It reads files only: nothing in the scanned tree is executed.
package codescan

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Karthik-099/holdfast/pkg/workspace"
)

type Rule struct {
	ID, Severity, CWE, Title, Fix string
}

// Rules is every rule, in the order the docs list them.
var Rules = []Rule{
	{"code/llm-output-exec", "critical", "CWE-94", "Model output reaches eval, exec, a shell or a subprocess",
		"Never execute model output. Map the answer to a fixed set of allowed actions, or run generated code only in a disposable sandbox with no credentials or network."},
	{"code/llm-output-sql", "high", "CWE-89", "Model output builds a raw SQL query",
		"Use parameterized queries. If the model writes SQL, run it as a read-only role limited to allowed tables."},
	{"code/llm-output-html", "high", "CWE-79", "Model output is rendered as HTML without escaping",
		"Escape model output, or sanitize it (DOMPurify, bleach) before rendering; render markdown with raw HTML disabled."},
	{"code/agent-tool-shell", "critical", "CWE-78", "Agent tool runs shell commands or code the model chooses",
		"Give the agent narrow tools with fixed commands and validated arguments, never a general shell or code REPL outside a sandbox."},
	{"code/agent-tool-ssrf", "high", "CWE-918", "Agent tool fetches a URL the model chooses",
		"Check the scheme and host against an allowlist before fetching, and block private, link-local and cloud metadata addresses."},
	{"code/agent-tool-file-access", "medium", "CWE-22", "Agent tool reads or writes a path the model chooses",
		"Resolve the path and check it stays inside one allowed directory (os.Root, Path.resolve().is_relative_to) before touching it."},
	{"code/secret-in-prompt", "high", "CWE-200", "A secret is placed in a prompt",
		"Keep credentials out of prompts: the model can repeat anything in its context. Let the tool use the secret server-side."},
	{"code/user-input-in-system-prompt", "medium", "CWE-1427", "User input is concatenated into the system prompt",
		"Put user text in a user message, not the system prompt, so it cannot rewrite the agent's instructions."},
	{"code/unsafe-deserialization", "medium", "CWE-502", "Model or data file is unpickled (code runs on load)",
		"Load weights with safetensors or torch.load(f, weights_only=True); never unpickle files you did not create."},
	{"code/trust-remote-code", "high", "CWE-494", "trust_remote_code=True runs code from the model hub on load",
		"Pin a reviewed revision (revision=<commit sha>) or vendor the model code instead of trusting the hub."},
	{"code/mcp-broad-filesystem", "high", "CWE-250", "MCP filesystem server is given / or a home directory",
		"Give the filesystem server only the project directories it needs."},
	{"code/mcp-unpinned-package", "medium", "CWE-829", "MCP server package is fetched unpinned on every start",
		"Pin an exact version (npx pkg@1.2.3, uvx pkg==1.2.3) so a hijacked release cannot reach the agent."},
	{"code/agent-loop-unbounded", "medium", "CWE-834", "Agent loop calls the model with no iteration cap",
		"Cap iterations and tool calls (max_iterations, max_turns or a counter) and set a token or cost budget."},
	{"code/llm-tls-disabled", "high", "CWE-295", "TLS verification is disabled in code that talks to a model API",
		"Remove verify=False / rejectUnauthorized: false / InsecureSkipVerify; add a private CA to the trust store instead."},
	{"code/scan-skipped", "low", "", "A source file was not scanned (too big or minified)",
		"Review the file by hand, or keep generated and bundled code out of the repository so code it hides gets scanned."},
}

var ruleByID = func() map[string]Rule {
	m := map[string]Rule{}
	for _, r := range Rules {
		m[r.ID] = r
	}
	return m
}()

const (
	maxFile  = 1 << 20   // bytes read from one file
	maxFiles = 50000     // files read in one scan
	maxTotal = 512 << 20 // bytes read in one scan
)

var skipDirs = map[string]bool{".git": true, "node_modules": true, "vendor": true, ".venv": true, "venv": true, "__pycache__": true,
	"site-packages": true, "dist": true, "build": true, ".next": true, ".tox": true, ".mypy_cache": true, ".pytest_cache": true}

// ErrTooMany is returned when a scan stops at maxFiles or maxTotal.
var ErrTooMany = errors.New("scan stopped: more than 50000 files or 512 MB of source")

type budget struct{ files, bytes int }

// Scan scans each path (a file or a directory) and returns findings sorted by severity, file and line. File paths
// in findings are slash paths: the path as given joined with the file's path under it.
func Scan(paths []string) ([]workspace.Finding, error) {
	var out []workspace.Finding
	b := &budget{}
	for _, p := range paths {
		fs, err := scanPath(p, b)
		out = append(out, fs...)
		if err != nil {
			return sortDedupe(out), err
		}
	}
	return sortDedupe(out), nil
}

func scanPath(p string, b *budget) ([]workspace.Finding, error) {
	st, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%s is a symlink; pass the real path", p)
	}
	prefix := filepath.ToSlash(filepath.Clean(p))
	if !st.IsDir() {
		r, err := os.OpenRoot(filepath.Dir(p))
		if err != nil {
			return nil, err
		}
		defer func() { _ = r.Close() }()
		name := filepath.Base(p)
		if minified(name) {
			return []workspace.Finding{skipped(prefix, "is minified")}, nil
		}
		if lang(name) == "" {
			return nil, nil
		}
		return readAndCheck(r.FS(), name, prefix, st.Size(), b)
	}
	// every read goes through os.Root, so no symlink in the scanned tree can lead outside it
	r, err := os.OpenRoot(p)
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	fsys := r.FS()
	var out []workspace.Finding
	err = fs.WalkDir(fsys, ".", func(rel string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if rel != "." && skipDirs[d.Name()] {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() { // symlinks and devices are skipped, not followed
			return nil
		}
		name := rel
		if prefix != "." {
			name = path.Join(prefix, rel)
		}
		if minified(rel) {
			out = append(out, skipped(name, "is minified"))
			return nil
		}
		if lang(rel) == "" {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		fs, err := readAndCheck(fsys, rel, name, info.Size(), b)
		out = append(out, fs...)
		return err
	})
	return out, err
}

func readAndCheck(fsys fs.FS, rel, name string, size int64, b *budget) ([]workspace.Finding, error) {
	if size > maxFile {
		return []workspace.Finding{skipped(name, fmt.Sprintf("is %d bytes, over the 1 MiB limit", size))}, nil
	}
	b.files++
	if b.files > maxFiles || b.bytes > maxTotal {
		return nil, ErrTooMany
	}
	f, err := fsys.Open(rel)
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFile)) // the file may grow after the size check
	_ = f.Close()
	if err != nil {
		return nil, err
	}
	b.bytes += len(data)
	return CheckFile(name, data), nil
}

func minified(name string) bool { return strings.HasSuffix(strings.ToLower(name), ".min.js") }

// skipped reports a file the scanner did not read, so a PR cannot hide code in it unnoticed.
func skipped(name, why string) workspace.Finding {
	r := ruleByID["code/scan-skipped"]
	return workspace.Finding{Rule: r.ID, Severity: r.Severity, File: name, Message: "not scanned: the file " + why + ".", Fix: r.Fix}
}

// lang picks the analyzer by file name, or "" for files the scanner does not read.
func lang(name string) string {
	base := strings.ToLower(path.Base(filepath.ToSlash(name)))
	switch {
	case strings.HasSuffix(base, ".min.js"), strings.HasSuffix(base, ".d.ts"):
		return ""
	case mcpConfigNames[base]:
		return "mcp"
	}
	switch path.Ext(base) {
	case ".py":
		return "py"
	case ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts":
		return "js"
	case ".go":
		return "go"
	case ".html", ".htm", ".jinja", ".jinja2", ".j2":
		return "tmpl"
	}
	return ""
}

// CheckFile runs the rules for one file's content. name decides the language and is the path findings carry.
func CheckFile(name string, data []byte) []workspace.Finding {
	var raw []hit
	switch lang(name) {
	case "py":
		raw = analyzePyJS(string(data), true)
	case "js":
		raw = analyzePyJS(string(data), false)
	case "go":
		raw = analyzeGo(name, data)
	case "tmpl":
		raw = analyzeTemplate(string(data))
	case "mcp":
		raw = analyzeMCP(data)
	}
	out := make([]workspace.Finding, 0, len(raw))
	for _, h := range raw {
		r := ruleByID[h.rule]
		sev := h.sev
		if sev == "" {
			sev = r.Severity
		}
		// the period ends the title SARIF importers cut from "message. Fix: ..."
		out = append(out, workspace.Finding{Rule: r.ID, Severity: sev, File: name, Line: h.line, CWE: r.CWE, Message: h.msg + ".", Fix: r.Fix})
	}
	return out
}

// hit is a raw finding before the rule table fills in severity, CWE and fix.
type hit struct {
	rule string
	line int
	msg  string
	sev  string // overrides the rule's default severity when set
}

var sevRank = map[string]int{"low": 1, "medium": 2, "high": 3, "critical": 4}

func sortDedupe(in []workspace.Finding) []workspace.Finding {
	sort.SliceStable(in, func(i, j int) bool {
		a, b := in[i], in[j]
		if sevRank[a.Severity] != sevRank[b.Severity] {
			return sevRank[a.Severity] > sevRank[b.Severity]
		}
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.Rule < b.Rule
	})
	out := in[:0]
	seen := map[string]bool{}
	for _, f := range in {
		k := fmt.Sprintf("%s\x00%s\x00%d", f.Rule, f.File, f.Line)
		if !seen[k] {
			seen[k] = true
			out = append(out, f)
		}
	}
	return out
}
