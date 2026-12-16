package host

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/integration"
)

func proc(t *testing.T, root, pid, cmdline, environ, uid string) {
	d := filepath.Join(root, pid)
	os.MkdirAll(d, 0o755)
	os.WriteFile(filepath.Join(d, "cmdline"), []byte(cmdline), 0o644)
	os.WriteFile(filepath.Join(d, "environ"), []byte(environ), 0o644)
	os.WriteFile(filepath.Join(d, "status"), []byte("Name:\tx\nUid:\t"+uid+"\t"+uid+"\n"), 0o644)
}

func TestDiscoverFindsAgentProcesses(t *testing.T) {
	root := t.TempDir()
	proc(t, root, "101", "npx\x00-y\x00@modelcontextprotocol/server-filesystem\x00/data\x00", "PATH=/bin\x00", "1000")
	proc(t, root, "102", "python3\x00app.py\x00", "OPENAI_API_KEY=sk-x\x00HOME=/root\x00", "0")
	proc(t, root, "103", "nginx\x00-g\x00daemon off;\x00", "PATH=/bin\x00", "0")
	os.MkdirAll(filepath.Join(root, "self"), 0o755)
	r, err := integration.LoadRules("../../../content/integrations/rules.yaml")
	if err != nil {
		t.Fatal(err)
	}
	env := integration.Env{Config: map[string]string{"proc_root": root, "host_label": "vm-1"}, Rules: r}
	if res, _ := (Provider{}).Test(context.Background(), env); !res.OK {
		t.Fatalf("%+v", res)
	}
	targets, err := Provider{}.Discover(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 2 {
		t.Fatalf("want MCP server + python agent, got %d: %+v", len(targets), targets)
	}
	var rootFinding bool
	for _, tg := range targets {
		for _, f := range tg.Findings {
			rootFinding = rootFinding || f.Rule == "host/runs-as-root"
		}
	}
	if !rootFinding {
		t.Fatal("root agent process should be flagged")
	}
}
