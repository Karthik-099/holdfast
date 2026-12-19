package canary

import (
	"testing"
	"time"
)

// FindHow waits for a free scan slot, so a flood of large bodies cannot run more scans at once than there are slots.
func TestFindHowBounded(t *testing.T) {
	for range cap(scanSlots) {
		scanSlots <- struct{}{}
	}
	done := make(chan struct{})
	go func() { Set{"k": "AKIAQ7F3X9LMZ2R8TBNA"}.FindHow("nothing here"); close(done) }()
	select {
	case <-done:
		t.Fatal("FindHow ran with every scan slot taken")
	case <-time.After(100 * time.Millisecond):
	}
	for range cap(scanSlots) {
		<-scanSlots
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("FindHow did not run once slots were free")
	}
}
