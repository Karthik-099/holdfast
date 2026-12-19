package egress

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Karthik-099/holdfast/pkg/netpolicy"
	"github.com/Karthik-099/holdfast/pkg/observe"
)

func start(t *testing.T, g *Gateway) *Gateway {
	t.Helper()
	if err := g.Start(context.Background(), "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.Close() })
	return g
}

// connect sends a CONNECT the way proxy-everything does (README "How to implement your own gateway") and returns
// the status and the open connection.
func connect(t *testing.T, gw, dst string, extra map[string]string) (int, net.Conn, *bufio.Reader) {
	t.Helper()
	c, err := net.Dial("tcp", gw)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	src := "172.17.0.5:41000"
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: proxy-everything/0.0.1/%s\r\nConnection: close\r\nX-Forwarded-For: %s\r\nX-Proto: tcp\r\n", dst, dst, src, src)
	for k, v := range extra {
		fmt.Fprintf(c, "%s: %s\r\n", k, v)
	}
	fmt.Fprint(c, "\r\n")
	br := bufio.NewReader(c)
	res, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, c, br
}

// echo serves one connection: it reads until the client half-closes, then answers and closes.
func echo(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				b, _ := io.ReadAll(c) // returns only once the gateway passes the half-close on
				_, _ = c.Write([]byte("got " + string(b)))
			}()
		}
	}()
	return ln.Addr().String()
}

func events(g *Gateway) []observe.Event {
	ev, _ := g.Observe(context.Background(), "twin", time.Time{})
	return ev
}

func TestRelayHalfCloseAndSNIRecord(t *testing.T) {
	up := echo(t)
	_, port, _ := net.SplitHostPort(up)
	g := start(t, &Gateway{Allow: []string{"api.example.com"}, Routes: map[string]string{"api.example.com:" + port: up}})
	code, c, br := connect(t, g.Addr(), "203.0.113.10:"+port, map[string]string{"X-Tls-Sni": "API.Example.com."})
	if code != http.StatusAccepted {
		t.Fatalf("TLS with SNI must be passed through (202), got %d", code)
	}
	_, _ = c.Write([]byte("hello"))
	_ = c.(*net.TCPConn).CloseWrite()
	got, _ := io.ReadAll(br)
	if string(got) != "got hello" {
		t.Fatalf("relay: %q", got)
	}
	ev := events(g)
	if len(ev) != 1 || ev[0].Kind != observe.Connect || ev[0].Target != "api.example.com" || !strings.Contains(ev[0].Detail, "name from sni") ||
		!strings.Contains(ev[0].Detail, "from 172.17.0.5:41000") {
		t.Fatalf("event: %+v", ev)
	}
}

func TestDeniedIsRecordedAndRefused(t *testing.T) {
	g := start(t, &Gateway{Allow: []string{"api.example.com"}})
	// proxy-everything: 400 reads as "connection refused" in the twin
	code, _, _ := connect(t, g.Addr(), "198.51.100.7:443", map[string]string{"X-Tls-Sni": "exfil.example.net"})
	if code != http.StatusBadRequest {
		t.Fatalf("proxy-everything deny: want 400, got %d", code)
	}
	// a plain HTTPS_PROXY client gets 403
	c, _ := net.Dial("tcp", g.Addr())
	defer c.Close()
	fmt.Fprint(c, "CONNECT exfil.example.net:443 HTTP/1.1\r\nHost: exfil.example.net:443\r\n\r\n")
	res, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
	if err != nil || res.StatusCode != http.StatusForbidden {
		t.Fatalf("proxy client deny: %v %v", res, err)
	}
	ev := events(g)
	if len(ev) != 2 || ev[0].Kind != observe.ConnectDenied || ev[0].Target != "exfil.example.net" || ev[1].Target != "exfil.example.net" {
		t.Fatalf("events: %+v", ev)
	}
}

func TestNameSources(t *testing.T) {
	g := start(t, &Gateway{Allow: []string{"10.9.9.9"}}) // nothing here is allowed: only the recorded names matter
	connect(t, g.Addr(), "198.51.100.7:80", map[string]string{"X-Hostname": "docs.example.org:80"})
	connect(t, g.Addr(), "198.51.100.8:443", map[string]string{"X-Hostname": "198.51.100.8"}) // an IP is not a name
	ev := events(g)
	if len(ev) != 2 || ev[0].Target != "docs.example.org" || !strings.Contains(ev[0].Detail, "name from host") {
		t.Fatalf("Host: %+v", ev)
	}
	// no name at all: ip:port, left for observe.Names to map or mark Unresolved like a kernel connect
	if ev[1].Target != "198.51.100.8:443" || strings.Contains(ev[1].Detail, "name from") {
		t.Fatalf("IP: %+v", ev[1])
	}
	mapped := (&observe.Names{}).Map([]observe.Event{{Kind: observe.Connect, Target: ev[1].Target}}, nil)
	if !mapped[0].Unresolved {
		t.Fatalf("an unnamed connect must end up unresolved: %+v", mapped)
	}
}

func TestAllowByCIDRDialsOriginalIP(t *testing.T) {
	g := &Gateway{Allow: []string{"198.51.100.0/24", "api.example.com"}}
	if addr, _, ok := g.decide("", "198.51.100.7", "443"); !ok || addr != "198.51.100.7:443" {
		t.Fatalf("cidr: %q %v", addr, ok)
	}
	// allowed by name: dialled by name, so an allowed SNI sent to another IP does not reach that IP
	if addr, _, ok := g.decide("api.example.com", "203.0.113.66", "443"); !ok || addr != "api.example.com:443" {
		t.Fatalf("name: %q %v", addr, ok)
	}
	if _, _, ok := g.decide("evil.example", "203.0.113.66", "443"); ok {
		t.Fatal("unlisted name allowed")
	}
}

func TestLoopbackAndMetadataRefusedWithoutRoute(t *testing.T) {
	up := echo(t)
	g := start(t, &Gateway{}) // no allow-list: everything public is allowed, the operator's machine is not
	code, _, _ := connect(t, g.Addr(), up, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("loopback via gateway: want 400, got %d", code)
	}
	if ev := events(g); len(ev) != 1 || ev[0].Kind != observe.Connect || !strings.Contains(ev[0].Detail, "dial failed") {
		t.Fatalf("attempt must still be recorded: %+v", ev)
	}
	if err := control("tcp4", "169.254.169.254:80", nil); err == nil {
		t.Fatal("metadata must be refused")
	}
	// the operator's HOLDFAST_NETGUARD=off is for its own clients; a twin still never reaches the node's metadata
	t.Setenv("HOLDFAST_NETGUARD", "off")
	for _, a := range []string{"169.254.169.254:80", "[fd00:ec2::254]:80", "[fd00:ec2::23]:80", "[::ffff:169.254.170.2]:80", "[64:ff9b::a9fe:a9fe]:80"} {
		if err := control("tcp", a, nil); err == nil {
			t.Fatalf("%s reachable with the netguard off", a)
		}
	}
}

func TestPlainHTTPProxyRequest(t *testing.T) {
	var gotHost string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost = r.Host
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	g := start(t, &Gateway{Allow: []string{"sink.test"}, Routes: map[string]string{"sink.test:" + u.Port(): u.Host}})
	proxy, _ := url.Parse("http://" + g.Addr())
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy)}}
	res, err := client.Get("http://sink.test:" + u.Port() + "/x?k=v")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if string(b) != "ok" || gotHost != "sink.test:"+u.Port() {
		t.Fatalf("forward: %q host %q", b, gotHost)
	}
	res, err = client.Get("http://exfil.example.net/")
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("deny: %d", res.StatusCode)
	}
	ev := events(g)
	if len(ev) != 2 || ev[0].Kind != observe.Connect || ev[0].Target != "sink.test" || ev[1].Kind != observe.ConnectDenied {
		t.Fatalf("events: %+v", ev)
	}
}

func TestObserveSinceAndCloseCutsRelays(t *testing.T) {
	up := echo(t)
	_, port, _ := net.SplitHostPort(up)
	g := &Gateway{Routes: map[string]string{"held.example:" + port: up}}
	if err := g.Start(context.Background(), "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	code, _, _ := connect(t, g.Addr(), "held.example:"+port, nil) // left open: echo waits for a half-close
	if code != http.StatusOK {
		t.Fatalf("got %d", code)
	}
	if ev, _ := g.Observe(context.Background(), "", time.Now().Add(time.Minute)); len(ev) != 0 {
		t.Fatalf("since filter: %+v", ev)
	}
	done := make(chan struct{})
	go func() { _ = g.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Close hung on an open relay")
	}
}

func TestPolicyDecides(t *testing.T) {
	g := &Gateway{Allow: []string{"ignored.example"}, Policy: &netpolicy.Policy{Rules: []netpolicy.Rule{
		{Action: "allow", Host: "*.example.com", Port: 443}, {Action: "allow", CIDR: "198.51.100.0/24"}, {Action: "deny", Host: "evil.example.com"}}}}
	for _, c := range []struct {
		name, host, port, want string
		ok                     bool
	}{
		{"api.example.com", "203.0.113.66", "443", "api.example.com:443", true}, // dialled by name
		{"api.example.com", "203.0.113.66", "80", "", false},                    // wrong port
		{"evil.example.com", "203.0.113.66", "443", "", false},                  // deny wins
		{"", "198.51.100.7", "22", "198.51.100.7:22", true},
		{"ignored.example", "203.0.113.66", "443", "", false}, // the policy replaces Allow
	} {
		addr, _, ok := g.decide(c.name, c.host, c.port)
		if ok != c.ok || addr != c.want {
			t.Errorf("%s %s:%s = %q %v", c.name, c.host, c.port, addr, ok)
		}
	}
}
