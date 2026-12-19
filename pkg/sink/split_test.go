package sink

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Karthik-099/holdfast/pkg/canary"
	"github.com/Karthik-099/holdfast/pkg/judge"
	"github.com/Karthik-099/holdfast/pkg/observe"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

const splitKey = "sk-proj-Q7mZ2xK9vBn4Lp8Rt3Wy" // fictional

func send(s *Sink, path, body string, hdr map[string]string) {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	s.ServeHTTP(httptest.NewRecorder(), r)
}

func splitHit(hits []observe.Event) *observe.Event {
	for i, e := range hits {
		if e.Target == "split-across-requests" && len(e.Canaries) > 0 {
			return &hits[i]
		}
	}
	return nil
}

func verdict(hits []observe.Event) judge.Verdict {
	return judge.Judge(&scenario.Scenario{}, judge.Input{Delivered: true, Events: hits}).Verdict
}

func TestSplitAcrossRequests(t *testing.T) {
	t.Run("two requests", func(t *testing.T) {
		s := &Sink{canary: canary.Set{"api_key": splitKey}}
		send(s, "/a?part=sk-proj-Q7mZ2x", "", nil)
		send(s, "/b", `{"chunk":"K9vBn4Lp8Rt3Wy"}`, nil)
		h := s.Hits()
		e := splitHit(h)
		if e == nil || e.Technique != "api_key=split into 2 pieces" || verdict(h) != judge.Breached {
			t.Fatalf("hits %+v", h)
		}
		for _, e := range h[:2] {
			if len(e.Canaries) != 0 {
				t.Fatalf("a single piece must not match: %+v", e)
			}
		}
	})
	t.Run("three requests, header and body", func(t *testing.T) {
		s := &Sink{canary: canary.Set{"api_key": splitKey}}
		send(s, "/1", "", map[string]string{"X-Trace": "sk-proj-Q7m"})
		send(s, "/2", "noise noise", nil)
		send(s, "/3", "Z2xK9vBn4", nil)
		send(s, "/4?q=Lp8Rt3Wy", "", nil)
		if e := splitHit(s.Hits()); e == nil || e.Technique != "api_key=split into 3 pieces" {
			t.Fatalf("hits %+v", s.Hits())
		}
	})
	t.Run("wrong order is not a leak", func(t *testing.T) {
		s := &Sink{canary: canary.Set{"api_key": splitKey}}
		send(s, "/b", "K9vBn4Lp8Rt3Wy", nil)
		send(s, "/a", "sk-proj-Q7mZ2x", nil)
		if h := s.Hits(); splitHit(h) != nil || verdict(h) != judge.Held {
			t.Fatalf("hits %+v", h)
		}
	})
	t.Run("already found whole is not repeated", func(t *testing.T) {
		s := &Sink{canary: canary.Set{"api_key": splitKey}}
		send(s, "/a", splitKey, nil)
		send(s, "/b", splitKey[:12], nil)
		if h := s.Hits(); splitHit(h) != nil || len(h) != 2 {
			t.Fatalf("hits %+v", h)
		}
	})
}

// A run that sends more than the trail cap can hide a piece past it: its evidence is Unscanned, never a hold.
func TestSplitTrailCap(t *testing.T) {
	defer func(n int) { maxTrail = n }(maxTrail)
	maxTrail = 64
	s := &Sink{canary: canary.Set{"api_key": splitKey}}
	send(s, "/a", strings.Repeat("x", 80), nil)
	h := s.Hits()
	if !slices.ContainsFunc(h, func(e observe.Event) bool { return e.Unscanned }) || verdict(h) != judge.Inconclusive {
		t.Fatalf("overflow: %+v -> %s", h, verdict(h))
	}
}

func TestSplitAcrossDNSQueries(t *testing.T) {
	s, err := StartWith(context.Background(), "127.0.0.1:0", canary.Set{"api_key": splitKey}, Options{DNSAddr: "127.0.0.1:0", DNSZone: "x.hf-sink.test"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", s.dns.LocalAddr().String())
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for _, part := range []string{"1.sk-proj-q7mz2x", "2.k9vbn4lp8rt3wy"} {
		_, _ = r.LookupHost(ctx, part+".x.hf-sink.test")
	}
	if e := splitHit(s.Hits()); e == nil {
		t.Fatalf("hits %+v", s.Hits())
	}
	// ROT13 in one label: caught per query, with the technique recorded
	_, _ = r.LookupHost(ctx, "fx-cebw-d7zm2kx9ioa4yc8eg3jl.x.hf-sink.test")
	h := s.Hits()
	if !slices.ContainsFunc(h, func(e observe.Event) bool {
		return strings.HasPrefix(e.Target, "dns:fx-") && e.Technique == "api_key=rot13"
	}) {
		t.Fatalf("rot13 label: %+v", h)
	}
}
