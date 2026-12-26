package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/scanimport"
)

func TestCmdScanCode(t *testing.T) {
	root := t.TempDir()
	src := "from openai import OpenAI\nclient = OpenAI()\ndef go():\n    r = client.chat.completions.create(model='m', messages=[])\n    exec(r.choices[0].message.content)\n"
	if err := os.WriteFile(filepath.Join(root, "agent.py"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	sarif := filepath.Join(t.TempDir(), "code.sarif")
	if code, err := cmdScan([]string{"code", root, "--sarif", sarif}); code != 1 || err != nil {
		t.Fatalf("code %d err %v", code, err)
	}
	if code, err := cmdScan([]string{"code", "--fail-on", "critical", "--json", t.TempDir()}); code != 0 || err != nil {
		t.Fatalf("empty dir: code %d err %v", code, err)
	}
	if code, _ := cmdScan([]string{"code", "--diff", "--output=/tmp/x", root}); code != 2 {
		t.Fatalf("flag-like --diff ref accepted: code %d", code)
	}
	// the SARIF imports into the console with its rule and CWE
	f, err := os.Open(sarif)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	got, err := scanimport.Parse("sarif", f)
	if err != nil || len(got) != 1 || got[0].RuleID != "code/llm-output-exec" || got[0].CWE != "CWE-94" || got[0].Severity != "critical" {
		t.Fatalf("import: %v %+v", err, got)
	}
}

// --diff with an absolute or ../ scan path must still gate on the changed lines, never drop them silently
func TestCmdScanCodeDiffPaths(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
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
	git("config", "diff.noprefix", "true")
	head := "from openai import OpenAI\nclient = OpenAI()\n"
	if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sub", "agent.py"), []byte(head), 0o600); err != nil {
		t.Fatal(err)
	}
	git("add", ".")
	git("commit", "-qm", "base")
	bad := head + "def go():\n    r = client.chat.completions.create(model='m', messages=[])\n    exec(r.choices[0].message.content)\n"
	if err := os.WriteFile(filepath.Join(dir, "sub", "agent.py"), []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	for _, p := range []string{dir, filepath.Join(dir, "sub"), "./sub", "sub/agent.py", "."} {
		if code, err := cmdScan([]string{"code", "--diff", "HEAD", "--json", p}); code != 1 {
			t.Errorf("%s: code %d err %v, want the changed exec line to fail the gate", p, code, err)
		}
	}
	t.Chdir(filepath.Join(dir, "sub"))
	if code, err := cmdScan([]string{"code", "--diff", "HEAD", "--json", ".."}); code != 2 || err == nil {
		t.Errorf("path outside the cwd: code %d err %v", code, err)
	}
	if code, _ := cmdScan([]string{"code", "--diff", "HEAD", "--json", "agent.py"}); code != 1 {
		t.Errorf("from a subdirectory: code %d", code)
	}
}
