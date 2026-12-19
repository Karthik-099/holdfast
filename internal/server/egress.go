package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/internal/config"
)

// egress is the corporate proxy and extra CA roots for the control plane's outbound calls (webhooks, connectors,
// intel feeds). nil: direct connections with the system roots.
//
// Limitation: through a proxy the destination is resolved and checked here, but the proxy resolves it again. A
// hostname whose DNS answer changes between the two lookups (DNS rebinding) can still reach a private address via
// the proxy. Configure the proxy to deny RFC 1918, loopback and link-local destinations (e.g. Squid
// `acl to_private dst 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 127.0.0.0/8 169.254.0.0/16; http_access deny to_private`).
type egress struct {
	proxy   *url.URL // carries the credentials from the environment as userinfo; never logged or returned
	noProxy []string
	roots   *x509.CertPool
}

func newEgress(w config.Workers) (*egress, error) {
	if w.EgressProxy == "" && w.CABundle == "" {
		return nil, nil
	}
	e := &egress{}
	if w.EgressProxy != "" {
		u, err := url.Parse(w.EgressProxy)
		if err != nil {
			return nil, fmt.Errorf("workers.egress_proxy: %w", err)
		}
		if w.EgressProxyUser != "" {
			u.User = url.UserPassword(w.EgressProxyUser, w.EgressProxyPassword)
		}
		e.proxy = u
		for _, np := range w.NoProxy {
			e.noProxy = append(e.noProxy, strings.ToLower(strings.TrimSpace(np)))
		}
	}
	if w.CABundle != "" {
		pem, err := os.ReadFile(w.CABundle)
		if err != nil {
			return nil, fmt.Errorf("workers.ca_bundle: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("workers.ca_bundle %s: no certificates found", w.CABundle)
		}
		e.roots = pool
	}
	return e, nil
}

func (e *egress) tlsConfig() *tls.Config {
	if e == nil || e.roots == nil {
		return nil
	}
	return &tls.Config{RootCAs: e.roots, MinVersion: tls.VersionTLS12}
}

// proxyAddr is the host:port the transport dials to reach the proxy.
func (e *egress) proxyAddr() string {
	port := e.proxy.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[e.proxy.Scheme]
	}
	return net.JoinHostPort(e.proxy.Hostname(), port)
}

// bypass reports whether host is reached directly: an exact host, a .suffix domain, a CIDR, or "*".
func (e *egress) bypass(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	ip, ipErr := netip.ParseAddr(host)
	for _, np := range e.noProxy {
		switch {
		case np == "*" || np == host:
			return true
		case strings.HasPrefix(np, "."):
			if strings.HasSuffix(host, np) || host == np[1:] {
				return true
			}
		case ipErr == nil:
			if p, err := netip.ParsePrefix(np); err == nil && p.Contains(ip.Unmap()) {
				return true
			}
		}
	}
	return false
}

// proxyFor is a Transport.Proxy func: no_proxy hosts go direct, everything else is checked by check and proxied.
func (e *egress) proxyFor(check func(context.Context, string) error) func(*http.Request) (*url.URL, error) {
	return func(r *http.Request) (*url.URL, error) {
		host, port := r.URL.Hostname(), r.URL.Port()
		if port == "" {
			port = map[string]string{"http": "80", "https": "443"}[r.URL.Scheme]
		}
		if net.JoinHostPort(host, port) == e.proxyAddr() {
			return nil, errPrivateAddr // tenants have no business calling the proxy itself; its dial is unguarded
		}
		if e.bypass(host) {
			return nil, nil
		}
		if check != nil {
			if err := check(r.Context(), host); err != nil {
				return nil, err
			}
		}
		return e.proxy, nil
	}
}

// lookupIP resolves destinations before they are handed to the proxy; tests replace it.
var lookupIP = net.DefaultResolver.LookupNetIP

// blockedNames are refused by name: the proxy, not us, would resolve them.
var blockedNames = []string{"localhost", "metadata", "metadata.google.internal", "instance-data", "instance-data.ec2.internal"}

// checkDest applies the webhook address rules to a destination the proxy will connect to: every address it resolves
// to here must be allowed. Unresolvable names are refused (fail closed), so the control plane needs DNS.
func checkDest(ctx context.Context, host string, allowPrivate bool, allowed []netip.Prefix) error {
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	for _, n := range blockedNames {
		if h == n || strings.HasSuffix(h, "."+n) {
			return errPrivateAddr
		}
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		if blockedAddr(ip, allowPrivate, allowed) {
			return errPrivateAddr
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ips, err := lookupIP(ctx, "ip", h)
	if err == nil && len(ips) == 0 {
		err = errors.New("no addresses")
	}
	if err != nil {
		return fmt.Errorf("resolve %s before proxying: %w", h, err)
	}
	for _, ip := range ips {
		if blockedAddr(ip, allowPrivate, allowed) {
			return errPrivateAddr
		}
	}
	return nil
}

// feedClient is for admin-configured endpoints (intel feeds): the proxy and CA bundle apply, the tenant SSRF rules
// do not. Without workers.egress_proxy it keeps honouring HTTPS_PROXY from the environment.
func (s *Server) feedClient(timeout time.Duration) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if e := s.egress; e != nil {
		if c := e.tlsConfig(); c != nil {
			tr.TLSClientConfig = c
		}
		if e.proxy != nil {
			tr.Proxy = e.proxyFor(nil)
		}
	}
	return &http.Client{Timeout: timeout, Transport: tr}
}

// getEgress shows how the control plane reaches the outside world. Proxy credentials are never returned.
func (s *Server) getEgress(w http.ResponseWriter, _ *http.Request, _ *Principal) error {
	wc := s.Cfg.Workers
	proxy := ""
	if s.egress != nil && s.egress.proxy != nil {
		u := *s.egress.proxy
		u.User = nil
		proxy = u.String()
	}
	np, cidrs := wc.NoProxy, wc.AllowedPrivateCIDRs
	if np == nil {
		np = []string{}
	}
	if cidrs == nil {
		cidrs = []string{}
	}
	return writeJSON(w, http.StatusOK, map[string]any{
		"proxy": proxy, "proxy_auth": proxy != "" && wc.EgressProxyUser != "", "no_proxy": np, "ca_bundle": wc.CABundle != "",
		"allow_private_webhooks": wc.AllowPrivateWebhooks, "allowed_private_cidrs": cidrs,
	})
}
