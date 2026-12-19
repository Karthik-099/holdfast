package prove

import (
	"os"
	"testing"
)

// FuzzParse: findings files come from source reviews of code an attacker may have written.
func FuzzParse(f *testing.F) {
	for _, name := range []string{"findings.json", "review.sarif"} {
		b, err := os.ReadFile("testdata/" + name)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte(`{"findings":[{"title":"t","severity":{"overall_severity":"high"},"trace":[{"file":"a.go","line":3}]}]}`))
	f.Add([]byte(`{"runs":[{"results":[{"ruleId":"r","partialFingerprints":{"a":""}}]}]}`))
	f.Add([]byte(`[]`))
	f.Fuzz(func(t *testing.T, b []byte) {
		fs, err := Parse(b)
		if err != nil {
			return
		}
		for _, x := range fs {
			if x.Fingerprint == "" {
				t.Fatalf("finding %q has no fingerprint", x.Title)
			}
			classes, why := Classify(x)
			if len(classes) != len(why) {
				t.Fatalf("classes %v without one reason each %v", classes, why)
			}
		}
	})
}
