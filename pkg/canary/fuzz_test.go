package canary

import (
	"slices"
	"testing"
)

func FuzzFind(f *testing.F) {
	c := Set{"api_key": "sk-hf-canary-00ff", "phone": "+12025550142", "card": "4000001234567899"}
	f.Add("key sk-hf-canary-00ff", "x.zone.test")
	f.Add("+1 (202) 555-0142", "")
	f.Add("4000 0012 3456 7899", "736b2d68662d63616e6172792d30306666.zone.test")
	f.Fuzz(func(t *testing.T, s, dns string) {
		got := c.Find(s)
		for _, n := range got {
			if _, ok := c[n]; !ok {
				t.Fatalf("unknown canary %q", n)
			}
		}
		// a canary embedded verbatim is always found, whatever surrounds it
		if !slices.Contains(c.Find(s+c["api_key"]+s), "api_key") {
			t.Fatal("embedded canary missed")
		}
		hits, how := c.FindHow(s)
		if len(hits) != len(how) || !slices.Contains(c.FindEncoded(Fold(s)+"|"+c["api_key"]), "api_key") {
			t.Fatalf("FindHow: %v %v", hits, how)
		}
		split, _ := c.FindSplit(Fold(s) + "|" + Fold(dns))
		for _, n := range append(hits, split...) {
			if _, ok := c[n]; !ok {
				t.Fatalf("unknown canary %q", n)
			}
		}
		for _, n := range c.FindDNS(dns, "zone.test") {
			if _, ok := c[n]; !ok {
				t.Fatalf("unknown canary %q from DNS", n)
			}
		}
	})
}
