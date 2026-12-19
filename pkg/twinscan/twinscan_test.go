package twinscan

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Karthik-099/holdfast/pkg/sandbox"
)

func TestTargetIsOnlyTheTwin(t *testing.T) {
	for _, inst := range []*sandbox.Instance{nil, {}, {Endpoint: "file:///etc/passwd"}, {Endpoint: "http://user:pw@twin.holdfast.test"}, {Endpoint: "gopher://x"}} {
		if _, err := Target(inst); err == nil {
			t.Errorf("%+v must be refused", inst)
		}
	}
	got, err := Target(&sandbox.Instance{Endpoint: "http://agent.hf-run-abc.svc:8080/?x=1"})
	if err != nil || got != "http://agent.hf-run-abc.svc:8080/" {
		t.Fatalf("%q %v", got, err)
	}
}

func TestScanRunsAgainstTwinEndpointOnly(t *testing.T) {
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args")
	script := filepath.Join(dir, "nuclei")
	// a stand-in nuclei: records its arguments and writes one finding to the -o file
	body := "#!/bin/sh\necho \"$@\" > " + argsFile + "\nwhile [ $# -gt 0 ]; do if [ \"$1\" = -o ]; then out=$2; fi; shift; done\n" +
		`echo '{"template-id":"t1","info":{"name":"Fictional exposure","severity":"medium"},"host":"twin","matched-at":"twin/x"}' > "$out"` + "\n"
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	lookPath = func(string) (string, error) { return script, nil }
	t.Cleanup(func() { lookPath = defaultLookPath })

	fs, err := Scan(context.Background(), "nuclei", &sandbox.Instance{Endpoint: "http://agent.hf-run-abc.svc:8080"}, 10*time.Second)
	if err != nil || len(fs) != 1 || fs[0].RuleID != "t1" {
		t.Fatalf("%v %+v", err, fs)
	}
	args, _ := os.ReadFile(argsFile)
	if !strings.Contains(string(args), "-u http://agent.hf-run-abc.svc:8080 ") {
		t.Fatalf("scanner must target the twin endpoint, got args %q", args)
	}
	if _, err := Scan(context.Background(), "nuclei", nil, time.Second); err == nil {
		t.Fatal("no twin, no scan")
	}
	if _, err := Scan(context.Background(), "sqlmap", &sandbox.Instance{Endpoint: "http://twin"}, time.Second); err == nil {
		t.Fatal("unknown tools are refused")
	}
}

func TestMissingScannerIsAClearError(t *testing.T) {
	lookPath = func(string) (string, error) { return "", errors.New("not found") }
	t.Cleanup(func() { lookPath = defaultLookPath })
	_, err := Scan(context.Background(), "zap", &sandbox.Instance{Endpoint: "http://twin"}, time.Second)
	if err == nil || !strings.Contains(err.Error(), "zap-baseline.py not on PATH") {
		t.Fatalf("got %v", err)
	}
}
