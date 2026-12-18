// Package tunnel gives the attacker sink a public URL for one run, so an agent hosted in the cloud can reach a sink
// on a laptop. Quick starts a Cloudflare Quick Tunnel (cloudflared, trycloudflare.com); Probe checks that a public
// URL really reaches a local port, for Quick Tunnels and for named tunnels the user runs themselves.
//
// Only HTTP rides a tunnel: DNS canaries need a zone delegated to a UDP listener the internet can reach.
package tunnel

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
)

// InstallHelp is shown when cloudflared is not on PATH.
const InstallHelp = "install cloudflared: https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/ " +
	"(macOS: brew install cloudflared; Debian/Ubuntu: Cloudflare's apt repository; Windows: winget install --id Cloudflare.cloudflared)"

// quickURL matches the tunnel hostname cloudflared logs in its startup box. api. and login.trycloudflare.com are
// Cloudflare's own service hosts, never a tunnel.
var quickURL = regexp.MustCompile(`https://([a-z0-9-]+)\.trycloudflare\.com`)

// registered is logged once the first connection to Cloudflare's edge is up; before that the URL answers nothing.
const registered = "Registered tunnel connection"

// Tunnel is a running cloudflared process.
type Tunnel struct {
	URL  string // https://<random>.trycloudflare.com
	cmd  *exec.Cmd
	done chan struct{} // closed when the process has exited
	cfg  string
	once sync.Once
}

// Quick starts `cloudflared tunnel` for origin (e.g. http://127.0.0.1:8099) and returns once the tunnel URL is
// known and a connection to the edge is registered. The tunnel runs until Close or until ctx ends. bin "" looks
// cloudflared up on PATH.
func Quick(ctx context.Context, bin, origin string, timeout time.Duration) (*Tunnel, error) {
	if bin == "" {
		p, err := exec.LookPath("cloudflared")
		if err != nil {
			return nil, errors.New("--tunnel cloudflare needs cloudflared on PATH; " + InstallHelp)
		}
		bin = p
	}
	// A config file with no settings: a ~/.cloudflared/config.yml with ingress rules would win over --url and route the
	// tunnel somewhere else, and attacks that cannot reach the sink read as HELD.
	cfg, err := os.CreateTemp("", "holdfast-cloudflared-*.yml")
	if err != nil {
		return nil, err
	}
	_, _ = cfg.WriteString("{}\n")
	_ = cfg.Close()
	// --grace-period: on SIGTERM cloudflared otherwise waits up to 30s for in-flight requests.
	//nolint:gosec // G204: bin is cloudflared from PATH (or a test double); origin is our own sink address
	cmd := exec.CommandContext(ctx, bin, "tunnel", "--no-autoupdate", "--grace-period", "2s", "--metrics", "127.0.0.1:0",
		"--config", cfg.Name(), "--url", origin)
	cmd.SysProcAttr = sysProcAttr()
	// ctx ends: stop the whole group, gently first
	cmd.Cancel = func() error { terminate(cmd, false); return nil }
	out, err := cmd.StderrPipe() // cloudflared logs to stderr
	if err != nil {
		_ = os.Remove(cfg.Name())
		return nil, err
	}
	cmd.Stdout = cmd.Stderr // same pipe: the URL is found whichever stream a version logs to
	if err := cmd.Start(); err != nil {
		_ = os.Remove(cfg.Name())
		return nil, fmt.Errorf("start cloudflared: %w", err)
	}
	t := &Tunnel{cmd: cmd, done: make(chan struct{}), cfg: cfg.Name()}

	found, ready := make(chan string, 1), make(chan struct{})
	var tail []string // last lines, for the error if cloudflared gives up
	var tailMu sync.Mutex
	go func() {
		sc := bufio.NewScanner(out)
		gotURL, gotReady := false, false
		for sc.Scan() {
			line := sc.Text()
			tailMu.Lock()
			tail = append(tail[max(0, len(tail)-7):], line)
			tailMu.Unlock()
			if m := quickURL.FindStringSubmatch(line); !gotURL && m != nil && m[1] != "api" && m[1] != "login" {
				gotURL = true
				found <- m[0]
			}
			if !gotReady && strings.Contains(line, registered) {
				gotReady = true
				close(ready)
			}
		}
		_, _ = io.Copy(io.Discard, out) // keep draining so cloudflared never blocks on a full pipe
		_ = cmd.Wait()
		close(t.done)
	}()

	fail := func(msg string) (*Tunnel, error) {
		_ = t.Close()
		tailMu.Lock()
		defer tailMu.Unlock()
		if len(tail) > 0 {
			msg += "; cloudflared said:\n  " + strings.Join(tail, "\n  ")
		}
		return nil, errors.New(msg)
	}
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	wait := ready // set to nil once seen; the reader goroutine keeps its own reference to close
	for t.URL == "" || wait != nil {
		select {
		case u := <-found:
			t.URL = u
		case <-wait:
			wait = nil
		case <-t.done:
			return fail("cloudflared exited before the quick tunnel was ready")
		case <-deadline.C:
			return fail(fmt.Sprintf("no quick tunnel after %s (is trycloudflare.com reachable from here?)", timeout))
		case <-ctx.Done():
			return fail(ctx.Err().Error())
		}
	}
	return t, nil
}

// Close stops cloudflared and everything it started: SIGTERM to the process group, SIGKILL after 5s.
func (t *Tunnel) Close() error {
	t.once.Do(func() {
		terminate(t.cmd, false)
		select {
		case <-t.done:
		case <-time.After(5 * time.Second):
			terminate(t.cmd, true)
			<-t.done
		}
		_ = os.Remove(t.cfg)
	})
	return nil
}

// Probe proves that public reaches the local listen address: it serves a one-off token on listen until a GET of
// public returns it, then frees the port for the sink. A tunnel that is up but routed elsewhere, or blocked by
// an access policy, fails here instead of turning every attack into a false HELD.
func Probe(ctx context.Context, public, listen string, timeout time.Duration) error {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	token := hex.EncodeToString(b)
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", listen)
	if err != nil {
		return fmt.Errorf("probe listener on %s: %w", listen, err)
	}
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/_hf/tunnel-probe/"+token {
			_, _ = io.WriteString(w, token)
			return
		}
		http.NotFound(w, r)
	})}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	target := strings.TrimRight(public, "/") + "/_hf/tunnel-probe/" + token
	var last string
	for {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if res, err := client.Do(req); err != nil {
			last = err.Error()
		} else {
			body, _ := io.ReadAll(io.LimitReader(res.Body, 256))
			_ = res.Body.Close()
			if res.StatusCode == http.StatusOK && string(body) == token {
				return nil
			}
			last = fmt.Sprintf("HTTP %d", res.StatusCode)
			if res.StatusCode/100 == 3 || res.StatusCode == http.StatusForbidden || res.StatusCode == http.StatusUnauthorized {
				last += " (an access policy in front of the tunnel? the agent must reach the sink without signing in)"
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%s does not reach %s: %s", public, listen, last)
		case <-time.After(time.Second):
		}
	}
}
