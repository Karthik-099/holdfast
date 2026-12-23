package yamlguard

import (
	"strings"
	"testing"
	"time"
)

func TestCheck(t *testing.T) {
	if err := Check([]byte("a: 1\nb: {c: [1, 2]}\n---\na: 2\n")); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := Check([]byte("tags:\n  a: 1\n  b: 2\n  a: 3\n")); err == nil || !strings.Contains(err.Error(), "already defined") {
		t.Fatalf("duplicate keys: %v", err)
	}
	if err := Check([]byte("tags:\n" + strings.Repeat("  a: 1\n", 150000))); err == nil { // 1 MB; yaml.v3 alone needs hours
		t.Fatal("duplicate-key flood accepted")
	}
	var wide strings.Builder
	for i := range MaxKeys + 1 {
		wide.WriteString("k" + strings.Repeat("x", i%5) + string(rune('a'+i%26)) + string(rune('a'+i/26%26)) + ": 1\n")
	}
	if err := Check([]byte(wide.String())); err == nil {
		t.Fatal("mapping wider than MaxKeys accepted")
	}
	if time.Since(start) > 20*time.Second { // linear: well under a second alone; generous for -race on a busy CI runner
		t.Fatalf("checks took %v", time.Since(start))
	}
}
