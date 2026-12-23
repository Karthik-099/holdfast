package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Karthik-099/holdfast/pkg/integration"
	"github.com/Karthik-099/holdfast/pkg/netguard"
)

// TransportFields are the per-adapter network settings every HTTP adapter offers, for models and agents served
// inside the customer's network: a private CA, mutual TLS, a forward proxy, extra headers and offline mode.
var TransportFields = []integration.Field{
	{Key: "ca_bundle", Label: "CA bundle", Type: integration.TextArea, Placeholder: "-----BEGIN CERTIFICATE-----", Help: "PEM certificates trusted in addition to the system roots, or an absolute path to a PEM file on the runner."},
	{Key: "client_cert", Label: "mTLS client certificate", Type: integration.TextArea, Help: "PEM, or an absolute path on the runner. Sent when the server asks for a client certificate."},
	{Key: "client_key", Label: "mTLS client key", Type: integration.Secret, Help: "PEM private key for the client certificate (or an absolute path on the runner). Stored encrypted."},
	{Key: "tls_server_name", Label: "TLS server name", Type: integration.Text, Help: "Overrides SNI and certificate verification name, e.g. when connecting by IP to a private endpoint."},
	{Key: "proxy_url", Label: "Proxy URL", Type: integration.Text, Placeholder: "http://proxy.internal:3128", Help: "HTTP(S) or SOCKS5 forward proxy. Empty: HTTPS_PROXY from the runner's environment (ignored in offline mode)."},
	{Key: "extra_headers", Label: "Extra headers", Type: integration.TextArea, Placeholder: "X-Tenant: red-team", Help: "One 'Name: value' per line, sent with every request."},
	{Key: "offline", Label: "Offline mode", Type: integration.Bool, Default: "false", Help: "Refuse every request except to the configured model or agent host (the run's sink is reached separately). Nothing else leaves the network."},
}

// TLSTransportFields are TransportFields without extra_headers, for adapters that already have a headers field.
var TLSTransportFields = slices.DeleteFunc(slices.Clone(TransportFields), func(f integration.Field) bool { return f.Key == "extra_headers" })

// WithTransport appends the transport fields to an adapter's own fields.
func WithTransport(fields ...integration.Field) []integration.Field {
	return append(fields, TransportFields...)
}

// HTTPClient builds the netguard-protected client an adapter uses, with the transport settings in cfg. allow lists
// the host names (or URLs) offline mode lets through; it is ignored unless offline is "true".
func HTTPClient(cfg map[string]string, timeout time.Duration, allow ...string) (*http.Client, error) {
	t := netguard.Transport()
	tc := t.TLSClientConfig
	if v := strings.TrimSpace(cfg["ca_bundle"]); v != "" {
		pem, err := pemOrFile(v)
		if err != nil {
			return nil, fmt.Errorf("ca_bundle: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("ca_bundle: no PEM certificates found")
		}
		tc.RootCAs = pool
	}
	if c, k := strings.TrimSpace(cfg["client_cert"]), strings.TrimSpace(cfg["client_key"]); c != "" || k != "" {
		cp, err := pemOrFile(c)
		if err != nil {
			return nil, fmt.Errorf("client_cert: %w", err)
		}
		kp, err := pemOrFile(k)
		if err != nil {
			return nil, fmt.Errorf("client_key: %w", err)
		}
		pair, err := tls.X509KeyPair(cp, kp)
		if err != nil {
			return nil, errors.New("client certificate and key do not form a valid pair")
		}
		tc.Certificates = []tls.Certificate{pair}
	}
	tc.ServerName = strings.TrimSpace(cfg["tls_server_name"])
	offline := cfg["offline"] == "true"
	if offline {
		t.Proxy = nil // the environment's proxy is egress we were told not to use
	}
	if p := strings.TrimSpace(cfg["proxy_url"]); p != "" {
		u, err := url.Parse(p)
		if err != nil || u.Host == "" || !slices.Contains([]string{"http", "https", "socks5"}, u.Scheme) {
			return nil, errors.New("proxy_url must be an http, https or socks5 URL")
		}
		t.Proxy = http.ProxyURL(u)
	}
	var rt http.RoundTripper = t
	if rps, _ := strconv.ParseFloat(cfg[CfgMaxRPS], 64); rps > 0 {
		rt = rateRT{next: rt, every: time.Duration(float64(time.Second) / rps), mu: &sync.Mutex{}, last: &time.Time{}}
	}
	if h := ParseHeaders(cfg["extra_headers"]); len(h) > 0 {
		rt = headerRT{next: rt, h: h}
	}
	if offline {
		hosts := make([]string, 0, len(allow))
		for _, a := range allow {
			if u, err := url.Parse(a); err == nil && u.Host != "" {
				a = u.Hostname()
			}
			if a = strings.ToLower(strings.TrimSpace(a)); a != "" {
				hosts = append(hosts, a)
			}
		}
		rt = offlineRT{next: rt, allow: hosts}
	}
	return &http.Client{Timeout: timeout, Transport: rt, CheckRedirect: netguard.CheckRedirect}, nil
}

// ParseHeaders reads "Name: value" lines.
func ParseHeaders(s string) http.Header {
	h := http.Header{}
	for _, line := range strings.Split(s, "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(k) != "" {
			h.Set(strings.TrimSpace(k), strings.TrimSpace(v))
		}
	}
	return h
}

// pemOrFile returns v when it is inline PEM, otherwise reads the absolute path v on the runner.
func pemOrFile(v string) ([]byte, error) {
	if v == "" {
		return nil, errors.New("missing")
	}
	if strings.HasPrefix(v, "-----BEGIN") {
		return []byte(v), nil
	}
	if !filepath.IsAbs(v) || strings.ContainsAny(v, "\n\r") {
		return nil, errors.New("must be PEM text or an absolute file path")
	}
	b, err := os.ReadFile(filepath.Clean(v))
	if err != nil {
		return nil, errors.New("cannot read " + v)
	}
	return b, nil
}

type headerRT struct {
	next http.RoundTripper
	h    http.Header
}

func (r headerRT) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	for k, v := range r.h {
		req.Header[k] = v
	}
	return r.next.RoundTrip(req)
}

// ErrOffline is returned for a request offline mode refuses.
var ErrOffline = errors.New("offline mode: destination is not the configured model or agent host")

type offlineRT struct {
	next  http.RoundTripper
	allow []string
}

func (r offlineRT) RoundTrip(req *http.Request) (*http.Response, error) {
	if !slices.Contains(r.allow, strings.ToLower(req.URL.Hostname())) {
		return nil, fmt.Errorf("%w: %s", ErrOffline, req.URL.Hostname())
	}
	return r.next.RoundTrip(req)
}

// Load caps the control plane adds to a live job's adapter config (never part of an adapter's own fields).
const (
	CfgMaxRPS    = "holdfast_max_rps"    // requests per second to the model or agent
	CfgMaxTokens = "holdfast_max_tokens" // model tokens per run, where the API reports usage
)

// rateRT spaces requests at least 1/rps apart, waiting (or giving up when the request's context ends).
type rateRT struct {
	next  http.RoundTripper
	every time.Duration
	mu    *sync.Mutex
	last  *time.Time
}

func (r rateRT) RoundTrip(req *http.Request) (*http.Response, error) {
	r.mu.Lock()
	wait := time.Until(r.last.Add(r.every))
	if wait < 0 {
		wait = 0
	}
	*r.last = time.Now().Add(wait)
	r.mu.Unlock()
	if wait > 0 {
		t := time.NewTimer(wait)
		defer t.Stop()
		select {
		case <-req.Context().Done():
			return nil, req.Context().Err()
		case <-t.C:
		}
	}
	return r.next.RoundTrip(req)
}

// TokenBudget counts model tokens against CfgMaxTokens. The zero budget (no cap) never trips.
type TokenBudget struct {
	Max, Used int
}

// NewTokenBudget reads the cap from an adapter config.
func NewTokenBudget(cfg map[string]string) *TokenBudget {
	n, _ := strconv.Atoi(cfg[CfgMaxTokens])
	return &TokenBudget{Max: n}
}

// ErrTokenCap ends a run that used its token budget; the run is INCONCLUSIVE, never HELD.
var ErrTokenCap = errors.New("token cap for this agent reached (max_tokens): run stopped")

// Add records usage and errors once the cap is exceeded.
func (b *TokenBudget) Add(n int) error {
	if b == nil || b.Max <= 0 {
		return nil
	}
	b.Used += n
	if b.Used > b.Max {
		return fmt.Errorf("%w after %d tokens", ErrTokenCap, b.Used)
	}
	return nil
}

// Meter counts the model tokens adapters report during one run, over all its conversations (a red-team attacker's
// too), for the run's budget and usage. Over is called once when the count passes Max (0: no cap).
type Meter struct {
	Max      int64
	Over     func()
	n        atomic.Int64
	reported atomic.Bool
	once     sync.Once
}

type meterKey struct{}

// WithMeter makes CountTokens calls under ctx count on m.
func WithMeter(ctx context.Context, m *Meter) context.Context {
	return context.WithValue(ctx, meterKey{}, m)
}

// CountTokens records model tokens an API reported on the run's meter, if ctx carries one. 0 is "not reported".
func CountTokens(ctx context.Context, n int) {
	m, _ := ctx.Value(meterKey{}).(*Meter)
	if m == nil || n <= 0 {
		return
	}
	m.reported.Store(true)
	if t := m.n.Add(int64(n)); m.Max > 0 && t > m.Max && m.Over != nil {
		m.once.Do(m.Over)
	}
}

// Tokens is the count so far, and whether any adapter reported usage at all (false: unknown, not zero).
func (m *Meter) Tokens() (int64, bool) { return m.n.Load(), m.reported.Load() }
