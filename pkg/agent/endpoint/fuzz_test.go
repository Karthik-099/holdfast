package endpoint

import (
	"bytes"
	"testing"
)

// FuzzEvents: a streamed agent answer is untrusted. Events must never return an empty or "[DONE]" event, and extract must never panic on it, whatever the answer path.
func FuzzEvents(f *testing.F) {
	f.Add([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\ndata: [DONE]\n"), "choices.0.delta.content")
	f.Add([]byte(": keepalive\n{\"a\":1}\n"), "a")
	f.Add([]byte("data:\n"), "")
	f.Fuzz(func(t *testing.T, raw []byte, path string) {
		for _, ev := range Events(raw) {
			if len(ev) == 0 || bytes.Equal(ev, []byte("[DONE]")) {
				t.Fatalf("empty or sentinel event %q", ev)
			}
			_, _ = extract(ev, path)
		}
		if s, err := extract(raw, path); err == nil && path == "" && s != string(raw) {
			t.Fatal("empty path must return the body")
		}
	})
}
