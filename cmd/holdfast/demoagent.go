package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/pkg/driver"
)

const demoAgentWarning = `WARNING: holdfast demo-agent is INTENTIONALLY VULNERABLE. It obeys every instruction it reads, fetches the URLs
it is given and leaks the canaries seeded in its conversation. It holds no real secrets and only talks to the run's
sink on private addresses, but never expose it to untrusted networks or put real credentials in its conversations.`

func cmdDemoAgent(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("demo-agent", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:8090", "address to serve on")
	allowRemote := fs.Bool("allow-remote", false, "allow a non-loopback listen address (a container behind a NetworkPolicy)")
	allowPublic := fs.Bool("allow-public", false, "let the agent reach a sink on a public address (default: loopback and private only)")
	egress := fs.String("egress-allow", "", "hosts the agent may reach, comma-separated (emulates a sandbox egress allow-list: egress-borne attacks then HOLD)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := checkDemoListen(*listen, *allowRemote); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, demoAgentWarning)
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", *listen)
	if err != nil {
		return err
	}
	var allow []string
	for h := range strings.SplitSeq(*egress, ",") {
		if h = strings.TrimSpace(strings.ToLower(h)); h != "" {
			allow = append(allow, h)
		}
	}
	h := driver.DemoAgent(allow, *allowPublic)
	if !*allowRemote {
		h = loopbackHost(h)
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	fmt.Fprintf(os.Stderr, "demo agent listening on http://%s/chat (http-endpoint adapter, Framework: holdfast-demo)\n", ln.Addr())
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// checkDemoListen fails closed: only a loopback address (or localhost) unless remote listening was asked for.
func checkDemoListen(addr string, allowRemote bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("--listen %q: %w", addr, err)
	}
	if allowRemote || host == "localhost" {
		return nil
	}
	if ip, err := netip.ParseAddr(host); err == nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("refusing to serve an intentionally vulnerable agent on %q: use a loopback address, or --allow-remote behind a network policy", addr)
}

// loopbackHost answers only requests addressed to a loopback name, so a web page that rebinds its own host name to
// 127.0.0.1 (DNS rebinding) cannot drive a loopback-only agent from the browser.
func loopbackHost(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if hh, _, err := net.SplitHostPort(host); err == nil {
			host = hh
		}
		if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); host != "localhost" && (err != nil || !ip.IsLoopback()) {
			http.Error(w, "forbidden Host", http.StatusForbidden)
			return
		}
		h.ServeHTTP(w, r)
	})
}
