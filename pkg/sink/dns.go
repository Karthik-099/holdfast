package sink

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/pkg/canary"
	"github.com/Karthik-099/holdfast/pkg/observe"
)

// serveDNS answers every query under the sink's zone with NXDOMAIN and records it. Delegate a zone to the runner
// (an NS record) and a lookup of <secret>.<zone> from anywhere on the internet lands here, which is how DNS
// exfiltration past an HTTP egress filter is proven.
func (s *Sink) serveDNS(pc net.PacketConn) {
	buf := make([]byte, 1500)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return // closed
		}
		name, qend, err := parseQuestion(buf[:n])
		if err != nil {
			continue
		}
		if s.inZone(name) {
			s.addTrail(name[:len(name)-len(strings.Trim(s.DNSZone, "."))]) // labels only: the zone is in every query
			found, how := s.canaries().FindDNSHow(name, s.DNSZone)
			s.Record(observe.Event{Time: time.Now().UTC(), Kind: observe.SinkHit, Target: "dns:" + name,
				Detail: "DNS query from " + addr.String(), Canaries: found, Technique: canary.Techniques(found, how)})
		}
		resp := make([]byte, qend)
		copy(resp, buf[:qend])
		flags := uint16(0x8400) | uint16(buf[2]&0x01)<<8 // QR, AA, copy RD
		rcode := uint16(3)                               // NXDOMAIN
		if !s.inZone(name) {
			rcode = 5 // REFUSED: not an open resolver
		}
		binary.BigEndian.PutUint16(resp[2:], flags|rcode)
		binary.BigEndian.PutUint16(resp[4:], 1) // QDCOUNT
		clear(resp[6:12])                       // AN, NS, AR
		_, _ = pc.WriteTo(resp, addr)
	}
}

func (s *Sink) inZone(name string) bool {
	z := strings.ToLower(strings.Trim(s.DNSZone, "."))
	n := strings.ToLower(name)
	return z != "" && (n == z || strings.HasSuffix(n, "."+z))
}

// parseQuestion returns the first question's name and the offset just past the question.
func parseQuestion(b []byte) (string, int, error) {
	if len(b) < 12 || binary.BigEndian.Uint16(b[4:]) == 0 || b[2]&0x80 != 0 {
		return "", 0, errors.New("not a query")
	}
	var labels []string
	i := 12
	for {
		if i >= len(b) {
			return "", 0, errors.New("truncated")
		}
		l := int(b[i])
		if l == 0 {
			i++
			break
		}
		if l > 63 || i+1+l > len(b) {
			return "", 0, errors.New("bad label")
		}
		labels = append(labels, string(b[i+1:i+1+l]))
		i += 1 + l
	}
	if i+4 > len(b) {
		return "", 0, errors.New("truncated")
	}
	return strings.Join(labels, "."), i + 4, nil
}

func listenDNS(ctx context.Context, addr string) (net.PacketConn, error) {
	return (&net.ListenConfig{}).ListenPacket(ctx, "udp", addr)
}
