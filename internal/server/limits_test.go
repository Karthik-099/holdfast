package server

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/config"
)

// twoReplicas starts two servers on one database, as two replicas behind a load balancer would run.
func twoReplicas(t *testing.T) (a, b *Server, urls [2]string) {
	d := testDB(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	var srv [2]*Server
	for i := range srv {
		cfg := testConfig()
		cfg.Auth.LoginRateLimit = 7
		s, err := New(d, log, cfg)
		if err != nil {
			t.Fatal(err)
		}
		ts := httptest.NewServer(s.Handler())
		t.Cleanup(ts.Close)
		srv[i], urls[i] = s, ts.URL
	}
	return srv[0], srv[1], urls
}

func TestLoginRateLimitSharedAcrossReplicas(t *testing.T) {
	_, _, urls := twoReplicas(t)
	var wg sync.WaitGroup
	var passed, limited atomic.Int32
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// a different unknown account each time, so only the per-IP limit can refuse
			body := fmt.Sprintf(`{"email":"nobody%d@acme.test","password":"wrong-password!"}`, i)
			resp, err := http.Post(urls[i%2]+"/api/v1/auth/login", "application/json", strings.NewReader(body))
			if err != nil {
				t.Error(err)
				return
			}
			resp.Body.Close()
			switch resp.StatusCode {
			case http.StatusUnauthorized:
				passed.Add(1)
			case http.StatusTooManyRequests:
				limited.Add(1)
			default:
				t.Errorf("status %d", resp.StatusCode)
			}
		}()
	}
	wg.Wait()
	if passed.Load() != 7 || limited.Load() != 23 {
		t.Fatalf("both replicas together let %d attempts through (%d limited), want exactly 7", passed.Load(), limited.Load())
	}
}

func TestLimiterAcrossReplicas(t *testing.T) {
	ctx := context.Background()
	a, b, _ := twoReplicas(t)
	la, lb := newLimiter(a.DB, "login-account", 5, 300*time.Millisecond), newLimiter(b.DB, "login-account", 5, 300*time.Millisecond)
	var wg sync.WaitGroup
	var ok atomic.Int32
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			l := la
			if i%2 == 1 {
				l = lb
			}
			allowed, err := l.allow(ctx, "ann@acme.test")
			if err != nil {
				t.Error(err)
			}
			if allowed {
				ok.Add(1)
			}
		}()
	}
	wg.Wait()
	if ok.Load() != 5 {
		t.Fatalf("allowed %d of 40 across two replicas, want 5", ok.Load())
	}
	if blocked, _ := lb.blocked(ctx, "ann@acme.test"); !blocked {
		t.Fatal("the other replica must see the key as blocked")
	}
	if blocked, _ := la.blocked(ctx, "bob@acme.test"); blocked {
		t.Fatal("an unrelated key is blocked")
	}
	if blocked, _ := newLimiter(a.DB, "catch-ip", 5, time.Minute).blocked(ctx, "ann@acme.test"); blocked {
		t.Fatal("limiters with different names must not share counters")
	}
	if err := la.reset(ctx, "ann@acme.test"); err != nil {
		t.Fatal(err)
	}
	if blocked, _ := lb.blocked(ctx, "ann@acme.test"); blocked {
		t.Fatal("reset on one replica must clear the key for all")
	}
	for i := 0; i < 5; i++ {
		_, _ = la.allow(ctx, "ann@acme.test")
	}
	time.Sleep(350 * time.Millisecond) // the window ends
	if allowed, err := lb.allow(ctx, "ann@acme.test"); err != nil || !allowed {
		t.Fatalf("a new window must start after the old one expires: %v %v", allowed, err)
	}
	if err := a.pruneLimits(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestSlackReplayAcrossReplicas(t *testing.T) {
	ctx := context.Background()
	a, b, _ := twoReplicas(t)
	var wg sync.WaitGroup
	var firsts atomic.Int32
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s := a
			if i%2 == 1 {
				s = b
			}
			// a long lifetime, so a slow runner cannot let the entry expire mid-race and count a real second use
			first, err := s.firstSeen(ctx, "conn:v0=abc", time.Minute)
			if err != nil {
				t.Error(err)
			}
			if first {
				firsts.Add(1)
			}
		}()
	}
	wg.Wait()
	if firsts.Load() != 1 {
		t.Fatalf("signature accepted %d times across two replicas, want once", firsts.Load())
	}
	if first, _ := b.firstSeen(ctx, "conn:v0=other", time.Minute); !first {
		t.Fatal("a different signature must be accepted")
	}
	if first, _ := a.firstSeen(ctx, "conn:v0=short", 100*time.Millisecond); !first {
		t.Fatal("a new signature must be accepted")
	}
	time.Sleep(250 * time.Millisecond)
	if err := a.pruneLimits(ctx); err != nil {
		t.Fatal(err)
	}
	if first, _ := b.firstSeen(ctx, "conn:v0=short", time.Minute); !first {
		t.Fatal("an expired entry must not block forever")
	}
	if first, _ := b.firstSeen(ctx, "conn:v0=abc", time.Minute); first {
		t.Fatal("a live entry must still block a replay")
	}
	if first, _ := a.firstSeen(ctx, "conn:v0=other", time.Minute); first {
		t.Fatal("pruning must keep live entries")
	}
}

// Replicas starting together on an empty database must create exactly one org.
func TestBootstrapConcurrentReplicas(t *testing.T) {
	d := testDB(t)
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for range 4 {
		cfg := testConfig()
		cfg.Bootstrap = config.Bootstrap{OrgName: "Acme", AdminEmail: "admin@acme.test", AdminPassword: adminPW}
		s, err := New(d, log, cfg)
		if err != nil {
			t.Fatal(err)
		}
		wg.Add(1)
		go func() { defer wg.Done(); errs <- s.RunBootstrap(ctx) }()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	var n int
	if err := d.AsSystem(ctx, func(tx pgx.Tx) error { return tx.QueryRow(ctx, `SELECT count(*) FROM orgs`).Scan(&n) }); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("orgs = %d, want 1", n)
	}
}

func TestClientIP(t *testing.T) {
	s := &Server{proxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("fd00::/8")}}
	none := &Server{}
	ip := func(s *Server, peer string, xff ...string) string {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = peer
		for _, v := range xff {
			r.Header.Add("X-Forwarded-For", v)
		}
		return s.clientIP(r)
	}
	for _, c := range []struct {
		s    *Server
		peer string
		xff  []string
		want string
	}{
		{none, "10.0.0.5:1234", []string{"198.51.100.7"}, "10.0.0.5"},                     // no trusted proxies: the peer, always
		{s, "203.0.113.9:1234", []string{"198.51.100.7"}, "203.0.113.9"},                  // spoofed header from an untrusted peer
		{s, "10.0.0.5:1234", []string{"198.51.100.7"}, "198.51.100.7"},                    // behind the load balancer
		{s, "10.0.0.5:1234", []string{"1.2.3.4, 198.51.100.7, 10.1.1.1"}, "198.51.100.7"}, // client-forged left entry, proxy chain right
		{s, "10.0.0.5:1234", []string{"1.2.3.4", "198.51.100.7"}, "198.51.100.7"},         // repeated headers join in order
		{s, "10.0.0.5:1234", nil, "10.0.0.5"},                                             // no header
		{s, "10.0.0.5:1234", []string{"10.2.2.2"}, "10.0.0.5"},                            // only trusted hops
		{s, "10.0.0.5:1234", []string{"evil, 198.51.100.7"}, "198.51.100.7"},              // junk left of the real hop is ignored
		{s, "10.0.0.5:1234", []string{"198.51.100.7, junk"}, "10.0.0.5"},                  // a malformed hop: the peer
		{s, "[fd00::1]:443", []string{"2001:db8::7"}, "2001:db8::7"},                      // IPv6
		{s, "[::ffff:10.0.0.5]:443", []string{"::ffff:198.51.100.7"}, "198.51.100.7"},     // v4-mapped
	} {
		if got := ip(c.s, c.peer, c.xff...); got != c.want {
			t.Errorf("peer %s xff %q: %s, want %s", c.peer, c.xff, got, c.want)
		}
	}
}

// Behind a trusted proxy each client gets its own login bucket; from an untrusted peer X-Forwarded-For changes nothing.
func TestLoginRateLimitTrustedProxy(t *testing.T) {
	d := testDB(t)
	try := func(base, xff string) int {
		req, _ := http.NewRequest("POST", base+"/api/v1/auth/login", strings.NewReader(`{"email":"nobody@acme.test","password":"wrong-password!"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Forwarded-For", xff)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	start := func(proxies ...string) string {
		cfg := testConfig()
		cfg.Auth.LoginRateLimit, cfg.Auth.LockoutThreshold = 2, 1000
		cfg.HTTP.TrustedProxies = proxies
		s, err := New(d, slog.New(slog.NewTextHandler(io.Discard, nil)), cfg)
		if err != nil {
			t.Fatal(err)
		}
		ts := httptest.NewServer(s.Handler())
		t.Cleanup(ts.Close)
		return ts.URL
	}
	untrusted := start()
	for i, want := range []int{401, 401, 429} { // a new forged address each time still shares the peer's bucket
		if code := try(untrusted, fmt.Sprintf("198.51.100.%d", i)); code != want {
			t.Fatalf("untrusted attempt %d: %d, want %d", i, code, want)
		}
	}
	if _, err := d.Pool.Exec(context.Background(), `DELETE FROM rate_counters`); err != nil {
		t.Fatal(err)
	}
	trusted := start("127.0.0.0/8", "::1/128")
	for i, want := range []int{401, 401, 429} {
		if code := try(trusted, "198.51.100.1"); code != want {
			t.Fatalf("trusted attempt %d: %d, want %d", i, code, want)
		}
	}
	if code := try(trusted, "198.51.100.2"); code != 401 {
		t.Fatalf("another client behind the proxy was limited: %d", code)
	}
	cfg := testConfig()
	cfg.HTTP.TrustedProxies = []string{"nope"}
	if _, err := New(d, slog.New(slog.NewTextHandler(io.Discard, nil)), cfg); err == nil {
		t.Fatal("a bad CIDR in http.trusted_proxies was accepted")
	}
}
