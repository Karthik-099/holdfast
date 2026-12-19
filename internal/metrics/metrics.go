// Package metrics is a minimal Prometheus text-format (0.0.4) registry: counters, gauges and histograms with
// labels, served on a separate listener with an optional bearer token. It exists so the control plane and runner
// can be scraped without pulling client_golang into the module graph.
package metrics

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Registry struct {
	mu   sync.Mutex
	fams []*Family
}

func NewRegistry() *Registry { return &Registry{} }

// Family is one metric name with a fixed label set; series are created on first use.
type Family struct {
	name, help, typ string
	labels          []string
	buckets         []float64 // histogram upper bounds, ascending, without +Inf
	fn              func() float64

	mu     sync.Mutex
	series map[string]*series
}

type series struct {
	lvs    []string
	v      float64  // counter / gauge value; histogram sum
	counts []uint64 // histogram: per bucket (non-cumulative), last is +Inf
	n      uint64
}

func (r *Registry) add(f *Family) *Family {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, g := range r.fams {
		if g.name == f.name {
			panic("metrics: duplicate metric " + f.name)
		}
	}
	f.series = map[string]*series{}
	r.fams = append(r.fams, f)
	return f
}

func (r *Registry) Counter(name, help string, labels ...string) *Family {
	return r.add(&Family{name: name, help: help, typ: "counter", labels: labels})
}

func (r *Registry) Gauge(name, help string, labels ...string) *Family {
	return r.add(&Family{name: name, help: help, typ: "gauge", labels: labels})
}

// GaugeFunc is read at scrape time; fn must be cheap and safe for concurrent use.
func (r *Registry) GaugeFunc(name, help string, fn func() float64) {
	r.add(&Family{name: name, help: help, typ: "gauge", fn: fn})
}

func (r *Registry) Histogram(name, help string, buckets []float64, labels ...string) *Family {
	if !slices.IsSorted(buckets) {
		panic("metrics: histogram buckets must be ascending: " + name)
	}
	return r.add(&Family{name: name, help: help, typ: "histogram", labels: labels, buckets: buckets})
}

func (f *Family) get(lvs []string) *series {
	if len(lvs) != len(f.labels) {
		panic(fmt.Sprintf("metrics: %s wants %d label values, got %d", f.name, len(f.labels), len(lvs)))
	}
	k := strings.Join(lvs, "\xff")
	s := f.series[k]
	if s == nil {
		s = &series{lvs: slices.Clone(lvs)}
		if f.typ == "histogram" {
			s.counts = make([]uint64, len(f.buckets)+1)
		}
		f.series[k] = s
	}
	return s
}

func (f *Family) Add(v float64, lvs ...string) {
	if f.typ == "counter" && v < 0 {
		return // counters only go up
	}
	f.mu.Lock()
	f.get(lvs).v += v
	f.mu.Unlock()
}

func (f *Family) Inc(lvs ...string) { f.Add(1, lvs...) }

func (f *Family) Set(v float64, lvs ...string) {
	f.mu.Lock()
	f.get(lvs).v = v
	f.mu.Unlock()
}

// Reset drops every series: for gauges rebuilt wholesale on each refresh, so vanished label values disappear.
func (f *Family) Reset() {
	f.mu.Lock()
	f.series = map[string]*series{}
	f.mu.Unlock()
}

func (f *Family) Observe(v float64, lvs ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.get(lvs)
	i, _ := slices.BinarySearch(f.buckets, v) // first bound >= v; len(buckets) is +Inf
	s.counts[i]++
	s.v += v
	s.n++
}

// ObserveSince records the seconds elapsed since t.
func (f *Family) ObserveSince(t time.Time, lvs ...string) { f.Observe(time.Since(t).Seconds(), lvs...) }

// Write renders every family in the text exposition format.
func (r *Registry) Write(w io.Writer) error {
	r.mu.Lock()
	fams := slices.Clone(r.fams)
	r.mu.Unlock()
	bw := bufio.NewWriter(w)
	for _, f := range fams {
		_, _ = fmt.Fprintf(bw, "# HELP %s %s\n# TYPE %s %s\n", f.name, escHelp(f.help), f.name, f.typ)
		if f.fn != nil {
			_, _ = fmt.Fprintf(bw, "%s %s\n", f.name, num(f.fn()))
			continue
		}
		f.mu.Lock()
		keys := make([]string, 0, len(f.series))
		for k := range f.series {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			s := f.series[k]
			if f.typ != "histogram" {
				_, _ = fmt.Fprintf(bw, "%s%s %s\n", f.name, labels(f.labels, s.lvs, "", ""), num(s.v))
				continue
			}
			var cum uint64
			for i, c := range s.counts {
				cum += c
				le := "+Inf"
				if i < len(f.buckets) {
					le = num(f.buckets[i])
				}
				_, _ = fmt.Fprintf(bw, "%s_bucket%s %d\n", f.name, labels(f.labels, s.lvs, "le", le), cum)
			}
			_, _ = fmt.Fprintf(bw, "%s_sum%s %s\n%s_count%s %d\n", f.name, labels(f.labels, s.lvs, "", ""), num(s.v), f.name, labels(f.labels, s.lvs, "", ""), s.n)
		}
		f.mu.Unlock()
	}
	return bw.Flush()
}

func labels(names, vals []string, extraName, extraVal string) string {
	if len(names) == 0 && extraName == "" {
		return ""
	}
	var b strings.Builder
	b.WriteByte('{')
	for i, n := range names {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(n + `="` + escLabel(vals[i]) + `"`)
	}
	if extraName != "" {
		if len(names) > 0 {
			b.WriteByte(',')
		}
		b.WriteString(extraName + `="` + escLabel(extraVal) + `"`)
	}
	b.WriteByte('}')
	return b.String()
}

var helpEsc = strings.NewReplacer(`\`, `\\`, "\n", `\n`)
var labelEsc = strings.NewReplacer(`\`, `\\`, "\n", `\n`, `"`, `\"`)

func escHelp(s string) string  { return helpEsc.Replace(s) }
func escLabel(s string) string { return labelEsc.Replace(s) }

func num(v float64) string {
	switch {
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	case math.IsNaN(v):
		return "NaN"
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}

// Handler serves the registry. A non-empty token is required as "Authorization: Bearer <token>".
func Handler(reg *Registry, token string) http.Handler {
	want := sha256.Sum256([]byte(token))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if token != "" {
			got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			h := sha256.Sum256([]byte(got)) // hashing first keeps the compare constant-time regardless of length
			if !ok || subtle.ConstantTimeCompare(h[:], want[:]) != 1 {
				w.Header().Set("WWW-Authenticate", `Bearer realm="metrics"`)
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_ = reg.Write(w)
	})
}

// Serve exposes GET /metrics on its own listener until ctx ends. Errors are logged, never fatal: losing
// metrics must not take the control plane or runner down.
func Serve(ctx context.Context, addr, token string, reg *Registry, log *slog.Logger) {
	mux := http.NewServeMux()
	mux.Handle("/metrics", Handler(reg, token))
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 16 << 10}
	go func() {
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shut)
	}()
	log.Info("metrics listening", "addr", addr, "token", token != "")
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error("metrics listener", "addr", addr, "err", err)
	}
}
