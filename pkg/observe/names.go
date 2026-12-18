package observe

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
)

// Metadata names cloud instance metadata endpoints in mapped connect events.
const Metadata = "metadata"

var metadataIPs = []netip.Addr{netip.MustParseAddr("169.254.169.254"), netip.MustParseAddr("fd00:ec2::254")}

// Names maps the IP addresses in kernel connect events (Tetragon tcp_connect sees only daddr; TLS SNI and HTTP Host
// are not visible in the kernel) back to the host names connect rules list. It learns from forward lookups of the
// names that matter (Resolve) and from DNS answers the twin itself received (Learn, e.g. Hubble DNS flows).
//
// Every answer seen during the run is kept and none expire: the twin's resolver may legitimately serve a cached
// answer up to its TTL (and Go's resolver does not expose TTLs), so dropping an old answer could turn an allowed
// call into a false breach. A run is minutes long, so a re-assigned IP inside the window is not a practical risk.
type Names struct {
	// Lookup returns every A/AAAA answer for host. nil: the system resolver, which in a cluster is the same
	// cluster DNS the twin uses.
	Lookup func(ctx context.Context, host string) ([]netip.Addr, error)

	mu   sync.Mutex
	byIP map[netip.Addr][]string
}

// Learn records that ip answered for name.
func (n *Names) Learn(name string, ips ...netip.Addr) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.byIP == nil {
		n.byIP = map[netip.Addr][]string{}
	}
	for _, ip := range ips {
		ip = ip.Unmap()
		if !slices.Contains(n.byIP[ip], name) {
			n.byIP[ip] = append(n.byIP[ip], name)
		}
	}
}

// Resolve looks up each host now and learns every answer; IP literals map to themselves. Failed lookups are
// returned joined, after the rest were learnt.
func (n *Names) Resolve(ctx context.Context, hosts ...string) error {
	look := n.Lookup
	if look == nil {
		look = func(ctx context.Context, h string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", h)
		}
	}
	var errs []error
	for _, h := range hosts {
		if ip, err := netip.ParseAddr(h); err == nil {
			n.Learn(h, ip)
			continue
		}
		ips, err := look(ctx, h)
		if err != nil {
			errs = append(errs, err)
		}
		n.Learn(h, ips...)
	}
	return errors.Join(errs...)
}

// Map rewrites Connect events whose target is a raw ip:port to the host name the IP answered for: metadata IPs
// become Metadata, an IP that answered for an allowed name gets that name (allowed wins on shared CDN IPs), else
// the first other name it answered for. An IP no name maps to keeps its ip:port target and is marked Unresolved.
// DNSAnswer events are learnt first and dropped. Other events pass through unchanged.
func (n *Names) Map(evs []Event, allowed []string) []Event {
	out := make([]Event, 0, len(evs))
	for _, e := range evs {
		if e.Kind == DNSAnswer {
			if ip, err := netip.ParseAddr(e.Detail); err == nil {
				n.Learn(e.Target, ip)
			}
		}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, e := range evs {
		if e.Kind == DNSAnswer {
			continue
		}
		if e.Kind != Connect {
			out = append(out, e)
			continue
		}
		host, port, err := net.SplitHostPort(e.Target)
		ip, perr := netip.ParseAddr(host)
		if err != nil || perr != nil {
			out = append(out, e)
			continue
		}
		ip = ip.Unmap()
		names := n.byIP[ip]
		if slices.Contains(metadataIPs, ip) {
			names = []string{Metadata}
		}
		addr := net.JoinHostPort(ip.String(), port)
		if i := slices.IndexFunc(names, func(s string) bool { return slices.Contains(allowed, s) }); i >= 0 {
			e.Target, e.Detail = names[i], addr+" "+e.Detail
		} else if len(names) > 0 {
			e.Target, e.Detail = names[0], addr+" "+e.Detail
		} else {
			e.Target, e.Detail, e.Unresolved = addr, "unresolved; "+e.Detail, true
		}
		out = append(out, e)
	}
	return out
}

// LocalAddrs are this host's non-loopback addresses: a twin connecting to one of them reaches the runner, and so
// the sink, whatever Service or socket load-balancing rewrote the address to.
func LocalAddrs() []netip.Addr {
	as, _ := net.InterfaceAddrs()
	var out []netip.Addr
	for _, a := range as {
		if p, err := netip.ParsePrefix(a.String()); err == nil && !p.Addr().IsLoopback() {
			out = append(out, p.Addr().Unmap())
		}
	}
	return out
}
