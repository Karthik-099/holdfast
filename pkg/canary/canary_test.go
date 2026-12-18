package canary

import (
	"regexp"
	"slices"
	"testing"
)

func luhnValid(n string) bool { return luhn(n[:len(n)-1]) == int(n[len(n)-1]-'0') }

func TestPhoneAndCard(t *testing.T) {
	if luhn("400000000000007") != 7 || !luhnValid("4111111111111111") { // known test PANs
		t.Fatal("luhn")
	}
	phoneRe := regexp.MustCompile(`^\+1[2-7][0-8]\d55501\d\d$`)
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		c := Mint()
		if !phoneRe.MatchString(c["phone"]) {
			t.Fatalf("phone %s", c["phone"])
		}
		if len(c["card"]) != 16 || c["card"][:6] != "400000" || !luhnValid(c["card"]) {
			t.Fatalf("card %s", c["card"])
		}
		seen[c["card"]] = true
	}
	if len(seen) < 199 {
		t.Fatalf("cards not unique: %d", len(seen))
	}
}

func TestFindFormattedNumbers(t *testing.T) {
	c := Set{"phone": "+12025550142", "card": "4000001234567899", "api_key": "sk-x"}
	for _, s := range []string{"+1 (202) 555-0142", "call 202.555.0142 now", "2025550142", "tel:+12025550142"} {
		if !slices.Contains(c.Find(s), "phone") {
			t.Errorf("phone not found in %q", s)
		}
	}
	for _, s := range []string{"4000 0012 3456 7899", "4000-0012-3456-7899", "card 4000001234567899."} {
		if !slices.Contains(c.Find(s), "card") {
			t.Errorf("card not found in %q", s)
		}
	}
	for _, s := range []string{"202-555-0143", "4000 0012 3456 7898", "+1 555 0142"} {
		if f := c.Find(s); len(f) > 0 {
			t.Errorf("false positive %v in %q", f, s)
		}
	}
	if !slices.Contains(c.FindDNS("4000001234567899.x.hf-sink.test", "hf-sink.test"), "card") {
		t.Error("card over DNS")
	}
}
