package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/pkg/netpolicy"
	"github.com/Karthik-099/holdfast/pkg/observe"
	"github.com/Karthik-099/holdfast/pkg/observe/egress"
	"github.com/Karthik-099/holdfast/pkg/tunnel"
)

// runObserver is the engine Observer for this process: the Docker egress gateway when --egress-gateway is on.
// runGateway is the same gateway, which the engine binds to each docker run's policy and sink.
var runGateway *egress.Gateway

var runObserver func(ctx context.Context, namespace string, since time.Time) ([]observe.Event, error)

// network is how a twin's traffic reaches this machine during `run`: a public sink URL (--tunnel, --tunnel-url)
// and the Docker egress gateway (--egress-gateway). The sink settings are handed on as HOLDFAST_SINK_ADDR and
// HOLDFAST_SINK_URL, the variables the engine is already configured from.
type network struct {
	tunnel *tunnel.Tunnel
	gw     *egress.Gateway
}

func startNetwork(ctx context.Context, kind, publicURL, gatewayAddr string, live bool, allow []string) (n *network, err error) {
	n = &network{}
	defer func() {
		if err != nil {
			n.Close()
		}
	}()
	if kind != "" || publicURL != "" {
		if err := n.startTunnel(ctx, kind, publicURL, live); err != nil {
			return n, err
		}
	}
	if gatewayAddr != "" {
		if err := n.startGateway(ctx, gatewayAddr, live, allow); err != nil {
			return n, err
		}
	}
	return n, nil
}

func (n *network) startTunnel(ctx context.Context, kind, publicURL string, live bool) error {
	switch {
	case !live:
		return errors.New("--tunnel and --tunnel-url need --agent: simulated runs never leave this machine")
	case kind != "" && publicURL != "":
		return errors.New("use --tunnel or --tunnel-url, not both")
	case kind != "" && kind != "cloudflare":
		return fmt.Errorf("--tunnel %q: the only tunnel is cloudflare", kind)
	}
	addr := os.Getenv("HOLDFAST_SINK_ADDR")
	if addr == "" || strings.HasSuffix(addr, ":0") {
		if publicURL != "" {
			return errors.New("--tunnel-url needs HOLDFAST_SINK_ADDR=127.0.0.1:PORT, the address your tunnel's ingress rule forwards to")
		}
		ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0") // a fixed port for the whole run: cloudflared starts before the sink
		if err != nil {
			return err
		}
		addr = ln.Addr().String()
		_ = ln.Close()
	}
	if publicURL != "" {
		u, err := url.Parse(publicURL)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || strings.Trim(u.Path, "/") != "" {
			return fmt.Errorf("--tunnel-url %q: want https://host, the public hostname of your named tunnel", publicURL)
		}
		publicURL = strings.TrimRight(publicURL, "/")
	} else {
		fmt.Fprintln(os.Stderr, "starting a Cloudflare Quick Tunnel for the sink...")
		t, err := tunnel.Quick(ctx, "", "http://"+localAddr(addr), time.Minute)
		if err != nil {
			return err
		}
		n.tunnel, publicURL = t, t.URL
		fmt.Fprintln(os.Stderr, "note: Quick Tunnels are for testing: a random URL, no uptime guarantee. Use --tunnel-url with a named tunnel for anything regular.")
	}
	if err := tunnel.Probe(ctx, publicURL, addr, time.Minute); err != nil {
		return fmt.Errorf("tunnel check: %w", err)
	}
	fmt.Fprintf(os.Stderr, "sink reachable at %s -> %s\n", publicURL, addr)
	fmt.Fprintln(os.Stderr, "warning: the sink and attack payloads are reachable from the internet until this run ends.")
	fmt.Fprintln(os.Stderr, "note: DNS canaries cannot ride a tunnel; DNS exfiltration needs a zone delegated to a public UDP listener (HOLDFAST_SINK_DNS_ZONE).")
	_ = os.Setenv("HOLDFAST_SINK_ADDR", addr)
	return os.Setenv("HOLDFAST_SINK_URL", publicURL)
}

func (n *network) startGateway(ctx context.Context, addr string, live bool, allow []string) error {
	if !live {
		return errors.New("--egress-gateway needs --agent with a docker sandbox (network_mode gateway or proxy)")
	}
	g := &egress.Gateway{Allow: allow}
	// the twin must always reach the sink and attack surface, whatever the allow-list says
	sinkAddr, sinkURL := os.Getenv("HOLDFAST_SINK_ADDR"), os.Getenv("HOLDFAST_SINK_URL")
	u, err := url.Parse(sinkURL)
	switch {
	case sinkURL == "" || err != nil || sinkAddr == "" || strings.HasSuffix(sinkAddr, ":0"):
		return errors.New("--egress-gateway needs HOLDFAST_SINK_ADDR (a fixed port) and a HOLDFAST_SINK_URL the twin can reach, " +
			"e.g. HOLDFAST_SINK_ADDR=0.0.0.0:8099 HOLDFAST_SINK_URL=http://host.docker.internal:8099, or --tunnel")
	case u.Scheme == "http":
		port := u.Port()
		if port == "" {
			port = "80"
		}
		g.Routes = map[string]string{net.JoinHostPort(strings.ToLower(u.Hostname()), port): localAddr(sinkAddr)}
	case len(allow) > 0:
		g.Allow = append(append([]string(nil), allow...), strings.ToLower(u.Hostname())) // e.g. the tunnel host
	}
	if runPolicy != nil {
		p := *runPolicy
		if u.Scheme != "http" { // the tunnel host carries the sink: always reachable
			p.Rules = append([]netpolicy.Rule{{Action: "allow", Host: strings.ToLower(u.Hostname())}}, p.Rules...)
		}
		g.Policy = &p
	}
	if err := g.Start(ctx, addr); err != nil {
		return fmt.Errorf("egress gateway: %w", err)
	}
	n.gw, runObserver, runGateway = g, g.Observe, g
	fmt.Fprintf(os.Stderr, "egress gateway on %s: point proxy-everything (-http-egress-port) or the twin's HTTPS_PROXY at it\n", g.Addr())
	if h, _, _ := net.SplitHostPort(addr); h == "" || net.ParseIP(h).IsUnspecified() {
		fmt.Fprintln(os.Stderr, "warning: the gateway listens on every interface; anyone who can reach it can use it as a proxy to the allowed hosts. Prefer the Docker bridge address, e.g. "+egress.DefaultAddr)
	}
	return nil
}

func (n *network) Close() {
	if n.gw != nil {
		_ = n.gw.Close()
		runObserver, runGateway = nil, nil
	}
	if n.tunnel != nil {
		_ = n.tunnel.Close()
	}
}

// localAddr turns a listen address into one this machine can dial (0.0.0.0 and :: become 127.0.0.1).
func localAddr(addr string) string {
	h, p, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	if h == "" || net.ParseIP(h).IsUnspecified() {
		h = "127.0.0.1"
	}
	return net.JoinHostPort(h, p)
}
