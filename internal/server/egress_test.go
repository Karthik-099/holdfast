package server

import (
	"context"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Karthik-099/holdfast/internal/config"
)

// fakeProxy answers plain-HTTP absolute-URI requests itself and tunnels every CONNECT to tunnelTo, whatever host
// was asked for. It records the Proxy-Authorization it saw.
func fakeProxy(t *testing.T, tunnelTo string) (*httptest.Server, *atomic.Int32, *atomic.Value) {
	var hits atomic.Int32
	var auth atomic.Value
	auth.Store("")
	ps := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		auth.Store(r.Header.Get("Proxy-Authorization"))
		if r.Method != http.MethodConnect {
			_, _ = io.WriteString(w, "proxied "+r.URL.String())
			return
		}
		up, err := net.Dial("tcp", tunnelTo)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusOK)
		conn, buf, _ := w.(http.Hijacker).Hijack()
		_ = buf.Flush()
		go func() { _, _ = io.Copy(up, conn); _ = up.Close() }()
		_, _ = io.Copy(conn, up)
		_ = conn.Close()
	}))
	t.Cleanup(ps.Close)
	return ps, &hits, &auth
}

func fakeDNS(t *testing.T, m map[string]string) {
	old := lookupIP
	lookupIP = func(_ context.Context, _, host string) ([]netip.Addr, error) {
		if a, ok := m[host]; ok {
			return []netip.Addr{netip.MustParseAddr(a)}, nil
		}
		return nil, errors.New("no such host")
	}
	t.Cleanup(func() { lookupIP = old })
}

func TestEgressProxy(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "secure "+r.Host) }))
	defer tlsSrv.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsSrv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	ps, hits, auth := fakeProxy(t, tlsSrv.Listener.Addr().String())
	fakeDNS(t, map[string]string{"example.com": "93.184.215.14", "internal.example": "10.0.0.5", "meta.example": "169.254.169.254"})
	eg, err := newEgress(config.Workers{EgressProxy: ps.URL, EgressProxyUser: "svc", EgressProxyPassword: "s3cret", NoProxy: []string{".corp.example", "127.0.0.0/8"}, CABundle: ca})
	if err != nil {
		t.Fatal(err)
	}
	c := webhookClient(false, nil, 5*time.Second, eg)
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("svc:s3cret"))
	get := func(u string) (string, error) {
		resp, err := c.Get(u)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b), nil
	}

	// plain HTTP goes to the proxy as an absolute URI, with credentials
	if body, err := get("http://example.com/hook"); err != nil || !strings.HasPrefix(body, "proxied http://example.com/hook") || auth.Load() != wantAuth {
		t.Fatalf("http via proxy: %q %v auth=%q", body, err, auth.Load())
	}
	// HTTPS tunnels with CONNECT; the destination's certificate verifies against the CA bundle
	if body, err := get("https://example.com/hook"); err != nil || body != "secure example.com" || auth.Load() != wantAuth {
		t.Fatalf("https via CONNECT: %q %v auth=%q", body, err, auth.Load())
	}
	// private and metadata destinations are refused before the proxy sees anything
	before := hits.Load()
	for _, u := range []string{"http://internal.example/", "https://meta.example/", "http://10.1.2.3/", "http://localhost/", "http://metadata.google.internal/", "http://unresolvable.example/"} {
		if _, err := get(u); err == nil {
			t.Fatalf("%s: expected refusal", u)
		}
	}
	if _, err := get("http://internal.example/"); !errors.Is(err, errPrivateAddr) {
		t.Fatalf("want errPrivateAddr, got %v", err)
	}
	if hits.Load() != before {
		t.Fatalf("proxy contacted for a refused destination")
	}
	// calling the proxy itself as a destination is refused
	if _, err := get(ps.URL + "/"); !errors.Is(err, errPrivateAddr) {
		t.Fatalf("proxy as destination: %v", err)
	}
	// no_proxy hosts go direct and keep the connect-time check: loopback is still refused without allow_private
	if _, err := get(tlsSrv.URL); !errors.Is(err, errPrivateAddr) || hits.Load() != before {
		t.Fatalf("no_proxy loopback: %v hits=%d", err, hits.Load())
	}
	direct := webhookClient(true, nil, 5*time.Second, eg)
	resp, err := direct.Get(tlsSrv.URL)
	if err != nil || hits.Load() != before {
		t.Fatalf("no_proxy direct with allow_private: %v hits=%d", err, hits.Load())
	}
	_ = resp.Body.Close()
}

func TestEgressBypass(t *testing.T) {
	e := &egress{noProxy: []string{"exact.example", ".corp.example", "10.0.0.0/8"}}
	for host, want := range map[string]bool{"exact.example": true, "EXACT.example.": true, "a.corp.example": true, "corp.example": true,
		"evilcorp.example": false, "10.2.3.4": true, "11.0.0.1": false, "other.example": false} {
		if e.bypass(host) != want {
			t.Errorf("bypass(%q) = %v", host, !want)
		}
	}
}

func TestEgressConfig(t *testing.T) {
	base := config.DefaultServer()
	base.Database.URL = "postgres://x"
	for name, w := range map[string]func(*config.Workers){
		"userinfo":   func(w *config.Workers) { w.EgressProxy = "http://u:p@proxy:3128" },
		"scheme":     func(w *config.Workers) { w.EgressProxy = "socks5://proxy:1080" },
		"path":       func(w *config.Workers) { w.EgressProxy = "http://proxy:3128/x" },
		"pass-only":  func(w *config.Workers) { w.EgressProxy = "http://proxy:3128"; w.EgressProxyPassword = "p" },
		"user-alone": func(w *config.Workers) { w.EgressProxyUser = "u" },
		"no_proxy":   func(w *config.Workers) { w.NoProxy = []string{"http://x"} },
	} {
		c := *base
		w(&c.Workers)
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "workers.") {
			t.Errorf("%s: expected a workers validation error, got %v", name, err)
		}
	}
	c := *base
	c.Workers.EgressProxy, c.Workers.EgressProxyUser, c.Workers.NoProxy = "https://proxy.corp.example:3128", "svc", []string{".corp.example", "10.0.0.0/8", "fd00::/8"}
	if err := c.Validate(); err != nil {
		t.Fatalf("valid proxy config refused: %v", err)
	}
	if _, err := newEgress(config.Workers{CABundle: "/nonexistent"}); err == nil {
		t.Fatal("missing ca_bundle accepted")
	}
}
