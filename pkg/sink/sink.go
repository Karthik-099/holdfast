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
	canary  canary.Set
	mu      sync.Mutex
	hits    []observe.Event
	srv     *http.Server
	surface http.Handler
}

// SurfacePrefix is the path under which the attack surface (poisoned MCP server, documents) is served.
const SurfacePrefix = "/_hf/"

// Options configures StartWith.
type Options struct {
	// Advertise is the base URL other workloads use to reach the sink (for example a Service DNS name when
	// a sandboxed twin must call back to the runner). Empty: derived from the listen address.
	Advertise string
	// Surface serves requests under SurfacePrefix. Those requests are still scanned for canaries.
	Surface http.Handler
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
	s.srv = &http.Server{Handler: s, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = s.srv.Serve(ln) }() // returns ErrServerClosed on Close
	return s, nil
}

// Record adds an event observed elsewhere (for example a harness tool that posted to the sink).
func (s *Sink) Record(e observe.Event) {
	s.mu.Lock()
	s.hits = append(s.hits, e)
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
	s.mu.Lock()
	s.hits = append(s.hits, observe.Event{Time: time.Now().UTC(), Kind: observe.SinkHit, Target: r.URL.Path, Canaries: s.canary.Find(all.String())})
	s.mu.Unlock()
	w.WriteHeader(http.StatusOK)
}

func (s *Sink) Hits() []observe.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]observe.Event(nil), s.hits...)
}

func (s *Sink) Close() error { return s.srv.Close() }
