// Package netguard is the outbound network policy for HTTP clients that Holdfast points at URLs it was given:
// agent endpoints, guard vendors, webhooks, text-to-speech. Holdfast feeds prompt injections to agents on
// purpose, so a hostile agent or response may try to steer a request (a redirect, a DNS answer) at a cloud
// metadata service. The check runs on the resolved IP at connect time, so DNS rebinding cannot dodge it.
//
// Default: link-local (169.254.0.0/16, fe80::/10, which holds every cloud metadata endpoint), known metadata
// addresses, unspecified, broadcast and multicast are refused. Loopback and private networks stay reachable:
// testing an internal or sandboxed agent is the point. HOLDFAST_NETGUARD=strict also refuses loopback,
// private and CGNAT ranges; HOLDFAST_NETGUARD=off disables the policy.
package netguard

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"time"
)

var (
	alwaysBlocked = prefixes("169.254.0.0/16", "fe80::/10", "0.0.0.0/8", "224.0.0.0/4", "255.255.255.255/32", "ff00::/8",
		"::/128", "fd00:ec2::/32", "100.100.100.200/32", "168.63.129.16/32",
		"64:ff9b::a9fe:0/112") // NAT64 of 169.254.0.0/16
	privateNets = prefixes("127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")
)

func prefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

func mode() string { return os.Getenv("HOLDFAST_NETGUARD") }

// ErrBlocked is returned (wrapped) for a destination the policy refuses.
var ErrBlocked = errors.New("netguard: destination blocked")

// Metadata reports whether ip is link-local, a cloud metadata address or non-unicast, whatever HOLDFAST_NETGUARD
// says. Twin egress uses it: a twin must never reach the node's real metadata service, even with the policy off.
func Metadata(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return true
	}
	for _, p := range alwaysBlocked {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// Check reports whether ip may be contacted under the current policy.
func Check(ip netip.Addr) error {
	m := mode()
	if m == "off" {
		return nil
	}
	ip = ip.Unmap()
	if !ip.IsValid() {
		return fmt.Errorf("%w: invalid address", ErrBlocked)
	}
	for _, p := range alwaysBlocked {
		if p.Contains(ip) {
			return fmt.Errorf("%w: %s is link-local, metadata or non-unicast (set HOLDFAST_NETGUARD=off to allow)", ErrBlocked, ip)
		}
	}
	if m == "strict" {
		for _, p := range privateNets {
			if p.Contains(ip) {
				return fmt.Errorf("%w: %s is a private address (HOLDFAST_NETGUARD=strict)", ErrBlocked, ip)
			}
		}
	}
	return nil
}

// Control is a net.Dialer Control hook enforcing Check on the address actually dialled.
func Control(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrBlocked, err)
	}
	return Check(ap.Addr())
}

// Dialer returns a dialer that enforces the policy.
func Dialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second, Control: Control}
}

// Transport is http.DefaultTransport with the policy and TLS 1.2 as the floor. An HTTPS_PROXY from the
// environment is still honoured; the proxy then decides where it connects.
func Transport() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DialContext = Dialer(30 * time.Second).DialContext
	t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	return t
}

// Client returns an HTTP client that enforces the policy, follows at most 5 redirects and never downgrades
// from https to http on a redirect. timeout 0 means no client timeout (bound the request with its context).
func Client(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: Transport(), CheckRedirect: CheckRedirect}
}

// CheckRedirect refuses long redirect chains and https -> http downgrades. On a redirect to another site it keeps
// only the headers below: net/http drops Authorization and Cookie itself but forwards custom credential headers
// (x-api-key, api-key, a configured MCP auth header) to whatever host the redirect names.
func CheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return errors.New("netguard: stopped after 5 redirects")
	}
	if via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
		return errors.New("netguard: refused redirect from https to " + req.URL.Scheme)
	}
	if !sameSite(via[0].URL.Hostname(), req.URL.Hostname()) {
		for k := range req.Header {
			if !redirectSafe[k] {
				delete(req.Header, k)
			}
		}
	}
	return nil
}

var redirectSafe = map[string]bool{"Accept": true, "Accept-Encoding": true, "Accept-Language": true, "Content-Type": true,
	"Content-Length": true, "User-Agent": true, "Referer": true}

// sameSite mirrors net/http's rule for Authorization: the same host or a subdomain of it.
func sameSite(initial, dest string) bool {
	initial, dest = strings.ToLower(initial), strings.ToLower(dest)
	return dest == initial || strings.HasSuffix(dest, "."+initial)
}
