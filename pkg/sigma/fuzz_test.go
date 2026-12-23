package sigma

import "testing"

// FuzzParseRules: uploaded Sigma rules (POST /sigma/coverage) are caller input; parsing must never panic and must
// keep its limits.
func FuzzParseRules(f *testing.F) {
	f.Add([]byte("title: x\nlogsource: {product: p}\ndetection: {s: {a|contains: [b, c]}, condition: s}\n---\ntitle: y\n"))
	f.Add([]byte("a: &x [1]\nb: *x\n"))
	f.Add([]byte("detection: [[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[x]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]\n"))
	f.Fuzz(func(t *testing.T, src []byte) {
		if out, err := ParseRules(src); err == nil && len(out) > MaxCoverageRules {
			t.Fatalf("%d rules accepted", len(out))
		}
	})
}
