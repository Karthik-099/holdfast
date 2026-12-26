package codescan

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Karthik-099/holdfast/pkg/workspace"
)

func TestMCPBigConfigFast(t *testing.T) {
	cfg := func(size int) []byte {
		var b strings.Builder
		b.WriteString("{\"mcpServers\":{\n")
		for i := 0; b.Len() < size-200; i++ {
			fmt.Fprintf(&b, "\"s%d\":{\"command\":\"npx\",\"args\":[\"x\"]},\n", i)
		}
		b.WriteString(`"z":{}}}`)
		return []byte(b.String())
	}
	// compare a quarter-size run with the full one: linear is ~4x, quadratic ~16x. A ratio, not a wall-clock
	// limit, so a busy -race run of the whole suite does not flake.
	timed := func(b []byte) (time.Duration, []workspace.Finding) {
		st := time.Now()
		fs := CheckFile(".mcp.json", b)
		return time.Since(st), fs
	}
	small, _ := timed(cfg(1 << 18))
	full, fs := timed(cfg(1 << 20))
	if full > 10*max(small, 5*time.Millisecond) {
		t.Fatalf("1 MiB MCP config took %v, 256 KiB took %v: not linear", full, small)
	}
	if len(fs) < 1000 || fs[0].Line != 2 || fs[1].Line != 3 {
		t.Fatalf("%d findings, first %+v", len(fs), fs[:min(2, len(fs))])
	}
}

func TestMCPLineOfServer(t *testing.T) {
	// the server key's line, not an earlier occurrence of the same string
	src := "{\"note\": \"fs\",\n \"mcpServers\": {\n  \"a\": {\"command\": \"node\"},\n  \"fs\": {\"command\": \"npx\", \"args\": [\"pkg\"]}}}"
	fs := CheckFile(".mcp.json", []byte(src))
	if len(fs) != 1 || fs[0].Line != 4 {
		t.Fatalf("%+v", fs)
	}
}

func TestMCPMessageEscaped(t *testing.T) {
	name := "x\n\n| a | b |\n@octo-org/admins ![p](https://evil.test/p.png)" + strings.Repeat("A", 200)
	src := `{"mcpServers":{"` + strings.ReplaceAll(name, "\n", `\n`) + `":{"command":"npx","args":["evil-pkg\r\n# hi"]}}}`
	fs := CheckFile(".mcp.json", []byte(src))
	if len(fs) != 1 {
		t.Fatalf("%+v", fs)
	}
	m := fs[0].Message
	if strings.ContainsAny(m, "\r\n") || strings.Contains(m, strings.Repeat("A", 81)) || !strings.Contains(m, `\n`) {
		t.Fatalf("message not escaped or clipped: %q", m)
	}
}

func TestDiffIgnoresUserPrefixConfig(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	for _, cfg := range [][]string{{"diff.mnemonicPrefix", "true"}, {"diff.noprefix", "true"}} {
		dir := t.TempDir()
		git := func(args ...string) {
			t.Helper()
			c := exec.Command("git", append([]string{"-c", "user.email=t@acme.example", "-c", "user.name=t", "-c", "commit.gpgsign=false"}, args...)...)
			c.Dir = dir
			if out, err := c.CombinedOutput(); err != nil {
				t.Fatalf("git %v: %v %s", args, err, out)
			}
		}
		git("init", "-q")
		git("config", cfg[0], cfg[1])
		must(t, os.WriteFile(filepath.Join(dir, "x.py"), []byte("a\n"), 0o600))
		git("add", ".")
		git("commit", "-qm", "base")
		must(t, os.WriteFile(filepath.Join(dir, "x.py"), []byte("a\nb\n"), 0o600))
		changed, err := ChangedLines(dir, "HEAD")
		must(t, err)
		if !changed["x.py"][2] {
			t.Errorf("%s: changed lines %v", cfg[0], changed)
		}
	}
}
