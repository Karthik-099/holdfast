package main

import (
	"testing"
	"time"
)

func TestPct(t *testing.T) {
	var d []time.Duration
	for i := 1; i <= 100; i++ {
		d = append(d, time.Duration(i)*time.Millisecond)
	}
	for p, want := range map[int]time.Duration{50: 50 * time.Millisecond, 95: 95 * time.Millisecond, 99: 99 * time.Millisecond, 100: 100 * time.Millisecond} {
		if got := pct(d, p); got != want {
			t.Errorf("p%d = %v, want %v", p, got, want)
		}
	}
	if pct(nil, 95) != 0 || pct(d[:1], 95) != time.Millisecond {
		t.Error("edge cases")
	}
}
