package server

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// clientIP is the address rate limits and token allow-lists key on. Without http.trusted_proxies it is the TCP
// peer. When the peer is a trusted proxy it is the right-most X-Forwarded-For entry that is not itself trusted:
// each proxy appends the address it saw, so everything left of that entry is whatever the client chose to send.
func (s *Server) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if !s.trustedProxy(host) {
		return host
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			return host // a malformed hop: fall back to the peer rather than guess
		}
		if a = a.Unmap(); !s.trustedProxy(a.String()) {
			return a.String()
		}
	}
	return host // only trusted hops (or no header): the request came from inside
}

func (s *Server) trustedProxy(ip string) bool {
	if len(s.proxies) == 0 {
		return false
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap()
	for _, p := range s.proxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
