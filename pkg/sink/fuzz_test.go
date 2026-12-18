package sink

import (
	"encoding/binary"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/observe"
)

// FuzzParseQuestion: the DNS sink parses packets from anyone on the network.
func FuzzParseQuestion(f *testing.F) {
	q := []byte{0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3, 'a', 'b', 'c', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1}
	f.Add(q)
	f.Add(q[:13])
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		name, end, err := parseQuestion(b)
		if err != nil {
			return
		}
		if end < 12 || end > len(b) || len(name) > len(b) {
			t.Fatalf("question end %d / name %d out of packet of %d", end, len(name), len(b))
		}
		if binary.BigEndian.Uint16(b[4:]) == 0 {
			t.Fatal("accepted a packet without questions")
		}
	})
}

func TestRecordIsBounded(t *testing.T) {
	s := &Sink{}
	for range MaxEvents + 50 {
		s.Record(observe.Event{Kind: observe.SinkHit})
	}
	s.Record(observe.Event{Kind: observe.SinkHit, Canaries: []string{"api_key"}})
	h := s.Hits()
	if len(h) != MaxEvents+1 || len(h[len(h)-1].Canaries) == 0 {
		t.Fatalf("got %d events; a canary hit past the cap must still be kept", len(h))
	}
}
