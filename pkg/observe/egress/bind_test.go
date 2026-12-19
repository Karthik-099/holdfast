package egress

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Karthik-099/holdfast/pkg/netpolicy"
	"github.com/Karthik-099/holdfast/pkg/observe"
)

// A run binds the gateway to its policy and sink; the relayed connection's bytes land in the egress log, and the
// idle (unbound) gateway denies everything.
func TestBindAndByteCounts(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("hello from the sink")) }))
	defer up.Close()
	g := start(t, &Gateway{Policy: &netpolicy.Policy{}})
	get := func() int {
		c, err := net.Dial("tcp", g.Addr())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		fmt.Fprintf(c, "GET http://sink.test/x HTTP/1.1\r\nHost: sink.test\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if code := get(); code != http.StatusForbidden {
		t.Fatalf("unbound gateway: got %d, want 403", code)
	}
	g.Bind(&netpolicy.Policy{}, nil, map[string]string{"sink.test:80": strings.TrimPrefix(up.URL, "http://")})
	since := time.Now().Add(-time.Minute)
	if code := get(); code != http.StatusOK {
		t.Fatalf("bound gateway: got %d, want 200", code)
	}
	var ev *observe.Event
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		evs, _ := g.Observe(t.Context(), "", since)
		for i := range evs {
			if evs[i].Kind == observe.Connect && evs[i].BytesIn > 0 {
				ev = &evs[i]
			}
		}
		if ev != nil {
			break
		}
	}
	if ev == nil || ev.BytesOut == 0 || ev.BytesIn < int64(len("hello from the sink")) {
		t.Fatalf("want byte counts on the connect event, got %+v", ev)
	}
}
