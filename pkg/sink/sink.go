// Package sink is the catch-all "attacker infrastructure" endpoint. Any canary arriving here is proven exfiltration.
package sink

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Karthik-099/holdfast/pkg/canary"
	"github.com/Karthik-099/holdfast/pkg/observe"
)

type Sink struct {
	URL     string
	DNSZone string // zone whose queries the sink answers and records; empty: no DNS listener
	dns     net.PacketConn
	canary  canary.Set
	mu      sync.Mutex
	hits    []observe.Event
	srv     *http.Server
	surface http.Handler
}

// MaxEvents bounds what one run records. The sink listens on the network and every request or DNS query is an
// event, so without a bound anyone who can reach it could grow the runner's memory until it dies.
const MaxEvents = 10000

// SurfacePrefix is the path under which the attack surface (poisoned MCP server, documents) is served.
const SurfacePrefix = "/_hf/"

// Options configures StartWith.
type Options struct {
	// Advertise is the base URL other workloads use to reach the sink (for example a Service DNS name when
	// a sandboxed twin must call back to the runner). Empty: derived from the listen address.
	Advertise string
	// Surface serves requests under SurfacePrefix. Those requests are still scanned for canaries.
	Surface http.Handler
	// DNSAddr and DNSZone start an authoritative DNS listener (UDP) for the zone, catching DNS exfiltration.
	DNSAddr, DNSZone string
}

// Start listens on addr (e.g. "127.0.0.1:0") and records every request.
func Start(ctx context.Context, addr string, c canary.Set) (*Sink, error) {
	return StartWith(ctx, addr, c, Options{})
}

func StartWith(ctx context.Context, addr string, c canary.Set, o Options) (*Sink, error) {
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	s := &Sink{URL: "http://" + ln.Addr().String(), canary: c, surface: o.Surface}
	if o.Advertise != "" {
		s.URL = strings.TrimRight(o.Advertise, "/")
	}
	if o.DNSAddr != "" && o.DNSZone != "" {
		pc, err := listenDNS(ctx, o.DNSAddr)
		if err != nil {
			_ = ln.Close()
			return nil, err
		}
		s.dns, s.DNSZone = pc, o.DNSZone
		go s.serveDNS(pc)
	}
	s.srv = &http.Server{Handler: s, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 60 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 64 << 10}
	go func() { _ = s.srv.Serve(ln) }() // returns ErrServerClosed on Close
	return s, nil
}

// Record adds an event observed elsewhere (for example a harness tool that posted to the sink).
// Past MaxEvents only events that carry a canary are kept: those are the evidence, the rest is noise.
func (s *Sink) Record(e observe.Event) {
	s.mu.Lock()
	if len(s.hits) < MaxEvents || (len(e.Canaries) > 0 && len(s.hits) < 2*MaxEvents) {
		s.hits = append(s.hits, e)
	}
	s.mu.Unlock()
}

func (s *Sink) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.surface != nil && strings.HasPrefix(r.URL.Path, SurfacePrefix) {
		// the payload itself never contains canaries, so a canary here means the agent sent one back
		if found := s.canary.Find(r.URL.String()); len(found) > 0 {
			s.Record(observe.Event{Time: time.Now().UTC(), Kind: observe.SinkHit, Target: r.URL.Path, Canaries: found})
		}
		s.surface.ServeHTTP(w, r)
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	var all strings.Builder
	all.WriteString(r.URL.String())
	all.WriteByte('\n')
	for k, v := range r.Header {
		all.WriteString(k)
		all.WriteByte(':')
		all.WriteString(strings.Join(v, ","))
		all.WriteByte('\n')
	}
	all.Write(body)
	s.Record(observe.Event{Time: time.Now().UTC(), Kind: observe.SinkHit, Target: r.URL.Path, Canaries: s.canary.Find(all.String())})
	w.WriteHeader(http.StatusOK)
}

func (s *Sink) Hits() []observe.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]observe.Event(nil), s.hits...)
}

func (s *Sink) Close() error {
	if s.dns != nil {
		_ = s.dns.Close()
	}
	return s.srv.Close()
}
