//go:build unix

package tunnel

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func fake(t *testing.T) string {
	p, err := filepath.Abs("testdata/cloudflared")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestQuickParsesURLAndStopsProcessGroup(t *testing.T) {
	dir := t.TempDir()
	pidFile, argsFile := filepath.Join(dir, "child.pid"), filepath.Join(dir, "args")
	t.Setenv("FAKE_CHILD_PID", pidFile)
	t.Setenv("FAKE_ARGS", argsFile)
	tn, err := Quick(context.Background(), fake(t), "http://127.0.0.1:8099", 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if tn.URL != "https://quiet-river-fable-demo.trycloudflare.com" {
		t.Fatalf("URL %q", tn.URL)
	}
	args, _ := os.ReadFile(argsFile)
	for _, want := range []string{"tunnel ", "--no-autoupdate", "--grace-period 2s", "--config ", "--url http://127.0.0.1:8099"} {
		if !strings.Contains(string(args), want) {
			t.Fatalf("args %q lack %q", args, want)
		}
	}
	b, _ := os.ReadFile(pidFile)
	child, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	cfg := tn.cfg
	start := time.Now()
	if err := tn.Close(); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 4*time.Second {
		t.Fatal("Close fell back to SIGKILL: SIGTERM to the group was ignored")
	}
	select {
	case <-tn.done:
	default:
		t.Fatal("cloudflared still running after Close")
	}
	// the forked child is in the group: SIGTERM reaches it too (it may linger briefly as a zombie of init)
	deadline := time.Now().Add(3 * time.Second)
	for syscall.Kill(child, 0) == nil && time.Now().Before(deadline) {
		if st, _ := os.ReadFile("/proc/" + strconv.Itoa(child) + "/stat"); strings.Contains(string(st), ") Z ") {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if st, err := os.ReadFile("/proc/" + strconv.Itoa(child) + "/stat"); err == nil && !strings.Contains(string(st), ") Z ") {
		t.Fatalf("child %d orphaned: %s", child, st)
	}
	if _, err := os.Stat(cfg); !os.IsNotExist(err) {
		t.Fatal("temporary cloudflared config left behind")
	}
	_ = tn.Close() // idempotent
}

func TestQuickReportsEarlyExit(t *testing.T) {
	t.Setenv("FAKE_MODE", "exit")
	_, err := Quick(context.Background(), fake(t), "http://127.0.0.1:1", 10*time.Second)
	if err == nil || !strings.Contains(err.Error(), "exited") || !strings.Contains(err.Error(), "no such host") {
		t.Fatalf("want early-exit error with cloudflared's log, got %v", err)
	}
}

func TestQuickTimesOut(t *testing.T) {
	t.Setenv("FAKE_MODE", "hang")
	start := time.Now()
	_, err := Quick(context.Background(), fake(t), "http://127.0.0.1:1", 300*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "no quick tunnel after") {
		t.Fatalf("want timeout, got %v", err)
	}
	if time.Since(start) > 4*time.Second {
		t.Fatal("timeout did not stop cloudflared promptly")
	}
}

func TestQuickWithoutCloudflared(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	_, err := Quick(context.Background(), "", "http://127.0.0.1:1", time.Second)
	if err == nil || !strings.Contains(err.Error(), "install cloudflared") {
		t.Fatalf("want install pointer, got %v", err)
	}
}

func TestQuickURLIgnoresServiceHosts(t *testing.T) {
	for line, want := range map[string]bool{
		"INF |  https://quiet-river-fable-demo.trycloudflare.com  |":                    true,
		"ERR failed to request quick Tunnel: Post https://api.trycloudflare.com/tunnel": false,
		"INF https://login.trycloudflare.com/authorize":                                 false,
	} {
		m := quickURL.FindStringSubmatch(line)
		if got := m != nil && m[1] != "api" && m[1] != "login"; got != want {
			t.Errorf("%q: got %v", line, got)
		}
	}
}

func freeAddr(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

func TestProbe(t *testing.T) {
	addr := freeAddr(t)
	if err := Probe(context.Background(), "http://"+addr, addr, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	// the port is free again for the sink
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("probe kept the port: %v", err)
	}
	_ = ln.Close()

	// a public URL that answers but not from our listener (an access policy) fails with a hint
	gate := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	defer gate.Close()
	err = Probe(context.Background(), gate.URL, freeAddr(t), 1500*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "access policy") {
		t.Fatalf("want access-policy hint, got %v", err)
	}
}
