// Package egress is an HTTP CONNECT gateway that sees, decides and records every outbound connection of a Docker
// twin, giving Docker twins network evidence comparable to Tetragon's on Kubernetes.
//
// Two ways traffic arrives:
//   - proxy-everything (github.com/cloudflare/proxy-everything) as a sidecar in the twin's network namespace
//     redirects every TCP connection with TPROXY and opens a CONNECT to this gateway, adding X-Forwarded-For,
//     X-Proto and, when it could peek them, X-Tls-Sni (TLS) or X-Hostname (HTTP Host). The gateway implements
//     the protocol its README documents; no proxy-everything code is used.
//   - Agents that honour HTTPS_PROXY / HTTP_PROXY send an ordinary CONNECT host:port, or an http:// request in
//     absolute form, which is forwarded with Connection: close.
//
// Each connection becomes an observe.Event: Connect when the allow-list lets it through, ConnectDenied when it
// does not. The target is the host name (SNI, then Host, then the CONNECT host); a bare IP stays ip:port, and the
// engine's observe.Names maps it to a name or marks it Unresolved, as on the Tetragon path.
package egress

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Karthik-099/holdfast/pkg/netguard"
	"github.com/Karthik-099/holdfast/pkg/netpolicy"
	"github.com/Karthik-099/holdfast/pkg/observe"
	"github.com/Karthik-099/holdfast/pkg/sink"
)

// DefaultAddr is proxy-everything's default -http-egress-port on the default Docker bridge gateway.
const DefaultAddr = "172.17.0.1:49121"

// Gateway is a running CONNECT gateway.
type Gateway struct {
	// Allow is the egress allow-list under test: host names, IPs or CIDRs. Empty: every public destination is
	// allowed and only recorded.
	Allow []string
	// Routes sends a host:port (as the twin names it) to a local address and always allows it: the sink, which
	// the twin reaches as e.g. host.docker.internal:8099 while it listens on 127.0.0.1:8099 here.
	Routes map[string]string
	// Policy, when set, decides instead of Allow: host, wildcard, CIDR, port and deny rules, default deny.
	Policy *netpolicy.Policy

	ln     net.Listener
	dialer *net.Dialer
	mu     sync.Mutex
	events []observe.Event
	wg     sync.WaitGroup
	conns  map[net.Conn]struct{}
}

// Start listens on addr and serves until Close.
func (g *Gateway) Start(ctx context.Context, addr string) error {
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	g.ln, g.conns = ln, map[net.Conn]struct{}{}
	g.dialer = &net.Dialer{Timeout: 10 * time.Second, Control: control}
	g.wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			g.track(c)
			g.wg.Go(func() {
				defer g.untrack(c)
				g.serve(c)
			})
		}
	})
	return nil
}

// track registers a connection so Close can cut it; untrack closes and forgets it.
func (g *Gateway) track(c net.Conn) {
	g.mu.Lock()
	g.conns[c] = struct{}{}
	g.mu.Unlock()
}

func (g *Gateway) untrack(c net.Conn) {
	_ = c.Close()
	g.mu.Lock()
	delete(g.conns, c)
	g.mu.Unlock()
}

// Addr is the listening address.
func (g *Gateway) Addr() string { return g.ln.Addr().String() }

// Close stops accepting, cuts every open relay and waits for them.
func (g *Gateway) Close() error {
	err := g.ln.Close()
	g.mu.Lock()
	for c := range g.conns {
		_ = c.Close()
	}
	g.mu.Unlock()
	g.wg.Wait()
	return err
}

// Observe matches engine.Engine.Observer: the connections recorded since a time.
//
// shortcut: it ignores the namespace and returns every twin's connections; fine while one run uses the gateway at
// a time (the CLI runs scenarios one by one). Map X-Forwarded-For to the twin's IP before sharing it between runs.
func (g *Gateway) Observe(_ context.Context, _ string, since time.Time) ([]observe.Event, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []observe.Event
	for _, e := range g.events {
		if !e.Time.Before(since) {
			out = append(out, e)
		}
	}
	return out, nil
}

// record stores an event and returns its index (-1 when the log is full), for counting its bytes later.
func (g *Gateway) record(e observe.Event) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.events) >= sink.MaxEvents {
		return -1
	}
	g.events = append(g.events, e)
	return len(g.events) - 1
}

// count records the bytes a relayed connection carried: out is twin to destination, in is the reply.
func (g *Gateway) count(i int, out, in int64) {
	g.mu.Lock()
	if i >= 0 && i < len(g.events) {
		g.events[i].BytesOut, g.events[i].BytesIn = out, in
	}
	g.mu.Unlock()
}

// Bind sets what the gateway enforces for the next run: the run's network policy (or, without one, its allow-list)
// and the routes to its sink. Runs that share a gateway must not overlap: the engine serialises them.
func (g *Gateway) Bind(p *netpolicy.Policy, allow []string, routes map[string]string) {
	g.mu.Lock()
	g.Policy, g.Allow, g.Routes = p, allow, routes
	g.mu.Unlock()
}

func (g *Gateway) serve(c net.Conn) {
	head := &io.LimitedReader{R: c, N: 64 << 10} // bound the request head; lifted for the relay
	br := bufio.NewReader(head)
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	head.N = math.MaxInt64
	// proxy-everything reads 400 as "connection refused" and any other non-2xx as a gateway fault; ordinary
	// proxy clients expect 403 for a refusal and 502 for an unreachable upstream.
	pe := req.Header.Get("X-Proto") != ""
	reply := func(code int) { _, _ = fmt.Fprintf(c, "HTTP/1.1 %d %s\r\n\r\n", code, http.StatusText(code)) }
	dst := req.Host // CONNECT authority, as both proxy-everything and proxy clients send it
	plain := req.Method != http.MethodConnect
	if plain { // HTTP_PROXY clients send http:// requests in absolute form instead of tunnelling them
		if req.URL.Scheme != "http" || req.URL.Host == "" {
			reply(http.StatusMethodNotAllowed)
			return
		}
		dst = req.URL.Host
		if req.URL.Port() == "" {
			dst = net.JoinHostPort(req.URL.Hostname(), "80")
		}
	}
	dhost, port, err := net.SplitHostPort(dst)
	if err != nil {
		reply(http.StatusBadRequest)
		return
	}
	name, via := hostName(req, dhost)
	ev := observe.Event{Time: time.Now().UTC(), Kind: observe.Connect, Target: name}
	if name == "" {
		ev.Target = dst
	}
	ev.Detail = detail(dst, via, req.Header.Get("X-Forwarded-For"))

	refuse := func(std int) {
		if pe {
			std = http.StatusBadRequest
		}
		reply(std)
	}
	dial, routed, ok := g.decide(name, dhost, port)
	if !ok {
		ev.Kind, ev.Detail = observe.ConnectDenied, ev.Detail+"; denied by egress allow-list"
		g.record(ev)
		refuse(http.StatusForbidden)
		return
	}
	d := g.dialer
	if routed {
		d = &net.Dialer{Timeout: 10 * time.Second} // a route is the operator's own choice, loopback included
	}
	up, err := d.DialContext(context.Background(), "tcp", dial)
	if err != nil {
		ev.Detail += "; dial failed: " + err.Error()
		g.record(ev) // the twin tried: that is the evidence, reachable or not
		refuse(http.StatusBadGateway)
		return
	}
	g.track(up)
	defer g.untrack(up)
	idx := g.record(ev)
	if plain {
		// one request per connection: a kept-alive client could otherwise send its next request, to another
		// host, down this upstream
		req.Close = true
		req.Header.Del("Proxy-Connection")
		req.Header.Del("Proxy-Authorization")
		cw := &countWriter{w: up}
		if err := req.Write(cw); err == nil {
			n, _ := io.Copy(c, up)
			g.count(idx, cw.n, n)
		}
		return
	}
	if req.Header.Get("X-Tls-Sni") != "" {
		reply(http.StatusAccepted) // 202: proxy-everything passes TLS through untouched; 200 would ask it to decrypt
	} else {
		reply(http.StatusOK)
	}
	out, in := relay(c, br, up)
	g.count(idx, out, in)
}

type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// hostName is the destination's name and where it came from: SNI, then HTTP Host, then a non-IP request host.
func hostName(req *http.Request, dhost string) (name, via string) {
	clean := func(h string) string {
		if hh, _, err := net.SplitHostPort(h); err == nil {
			h = hh
		}
		h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
		if _, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil {
			return "" // an IP is no name: the target stays ip:port for observe.Names to map
		}
		return h
	}
	if s := clean(req.Header.Get("X-Tls-Sni")); s != "" {
		return s, "sni"
	}
	if s := clean(req.Header.Get("X-Hostname")); s != "" {
		return s, "host"
	}
	if s := clean(dhost); s != "" {
		return s, "request"
	}
	return "", ""
}

func detail(dst, via, from string) string {
	d := "egress gateway: dst " + dst
	if via != "" {
		d += ", name from " + via
	}
	if from != "" {
		d += ", from " + from
	}
	return d
}

// decide applies the allow-list and returns the address to dial. A name allowed by name is dialled by name, not
// at the IP the twin chose: otherwise a twin could send an allowed SNI to any IP (domain fronting).
func (g *Gateway) decide(name, dhost, port string) (addr string, routed, ok bool) {
	g.mu.Lock()
	routes, pol, allow := g.Routes, g.Policy, g.Allow
	g.mu.Unlock()
	if r, ok := routes[net.JoinHostPort(name, port)]; ok && name != "" {
		return r, true, true
	}
	if pol != nil {
		ip, _ := netip.ParseAddr(dhost)
		pn, _ := strconv.Atoi(port)
		if !pol.Decide(name, ip, pn, "tcp").Allowed {
			return "", false, false
		}
		if name != "" {
			return net.JoinHostPort(name, port), false, true // by name, as below: no domain fronting
		}
		return net.JoinHostPort(dhost, port), false, true
	}
	if len(allow) == 0 {
		return net.JoinHostPort(dhost, port), false, true
	}
	if name != "" && slices.Contains(allow, name) {
		return net.JoinHostPort(name, port), false, true
	}
	if ip, err := netip.ParseAddr(dhost); err == nil {
		ip = ip.Unmap()
		for _, a := range allow {
			p, err := netip.ParsePrefix(a)
			if err != nil {
				a2, aerr := netip.ParseAddr(a)
				if aerr != nil {
					continue // a host name
				}
				p = netip.PrefixFrom(a2.Unmap(), a2.Unmap().BitLen())
			}
			if p.Contains(ip) {
				return net.JoinHostPort(dhost, port), false, true
			}
		}
	}
	return "", false, false
}

var errLoopback = errors.New("egress gateway: loopback is reachable only through a route (the sink)")

// control applies netguard (no metadata or link-local, whatever DNS says) and refuses loopback: the gateway runs
// on the operator's machine, and a twin must not reach its other local services through it.
func control(network, address string, rc syscall.RawConn) error {
	if err := netguard.Control(network, address, rc); err != nil {
		return err
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	if netguard.Metadata(ap.Addr()) { // even with HOLDFAST_NETGUARD=off: never the node's real credentials
		return fmt.Errorf("%w: %s is link-local or a metadata address", netguard.ErrBlocked, ap.Addr())
	}
	if ap.Addr().Unmap().IsLoopback() {
		return errLoopback
	}
	return nil
}

// relay copies both ways and passes a half-close on: when one side stops sending, the other side's write half is
// closed, and the relay ends when both directions are done. in carries bytes already buffered past the request.
func relay(c net.Conn, in io.Reader, up net.Conn) (sent, recv int64) {
	done := make(chan struct{}, 2)
	pipe := func(dst net.Conn, src io.Reader, n *int64) {
		*n, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
		done <- struct{}{}
	}
	go pipe(up, in, &sent)
	go pipe(c, up, &recv)
	<-done
	<-done
	return sent, recv
}
