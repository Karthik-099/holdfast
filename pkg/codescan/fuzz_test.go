package codescan

import (
	"slices"
	"testing"
)

func seeds(f *testing.F) {
	f.Add(pyHead + "def a():\n    r = client.chat.completions.create()\n    exec(f\"{r!r:>10} {{x}}\")\n")
	f.Add(jsHead + "const t = tool({ execute: async ({ url }) => { await fetch(`${url}/${`${x}`}`) } })\n")
	f.Add("x = '''unterminated\n")
	f.Add("const re = /[/]/; const s = `a${b`c${d}`}`; // }\n<p>Don't</p>")
	f.Add("f'{'")
	f.Add("`${")
	f.Add("a(b(c(d(\n")
}

// FuzzPython checks the Python lexer and analyzer never panic or hang, and are deterministic.
func FuzzPython(f *testing.F) {
	seeds(f)
	f.Fuzz(func(t *testing.T, src string) {
		a, b := analyzePyJS(src, true), analyzePyJS(src, true)
		if !slices.Equal(a, b) {
			t.Fatal("not deterministic")
		}
	})
}

// FuzzJS checks the JavaScript/TypeScript lexer and analyzer never panic or hang, and are deterministic.
func FuzzJS(f *testing.F) {
	seeds(f)
	f.Fuzz(func(t *testing.T, src string) {
		a, b := analyzePyJS(src, false), analyzePyJS(src, false)
		if !slices.Equal(a, b) {
			t.Fatal("not deterministic")
		}
	})
}

// FuzzGoAndConfigs covers the Go, MCP config and template analyzers.
func FuzzGoAndConfigs(f *testing.F) {
	f.Add("package x\nimport \"github.com/openai/openai-go\"\nfunc f() { for { c.Chat.Completions.New() } }\n")
	f.Add(`{"mcpServers":{"a":{"command":"npx","args":["@modelcontextprotocol/server-filesystem","/"]}}}`)
	f.Add("{{ answer|safe }}")
	f.Fuzz(func(t *testing.T, src string) {
		for _, n := range []string{"a.go", ".mcp.json", "t.html"} {
			CheckFile(n, []byte(src))
		}
	})
}
