package pii

import (
	"strings"
	"testing"
)

func TestRedact(t *testing.T) {
	cases := []struct{ in, want string }{
		{"mail jo.doe+x@corp.example.com now", "mail [REDACTED:email] now"},
		{"card 4111 1111 1111 1111.", "card [REDACTED:card]."},
		{"card 4111-1111-1111-1111", "card [REDACTED:card]"},
		{"ssn 123-45-6789", "ssn [REDACTED:ssn]"},
		{"aadhaar 2345 6789 0124", "aadhaar [REDACTED:aadhaar]"},
		{"pan ABCPE1234F ok", "pan [REDACTED:pan] ok"},
		{"call +14155550123 or +44 20 7946 0958", "call [REDACTED:phone] or [REDACTED:phone]"},
		{"call (415) 555-0123 or 415-555-0123", "call [REDACTED:phone] or [REDACTED:phone]"},
	}
	for _, c := range cases {
		if got, _ := Redact(c.in, nil); got != c.want {
			t.Errorf("Redact(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestNoFalsePositives(t *testing.T) {
	for _, in := range []string{
		"card 4111 1111 1111 1112",    // fails Luhn
		"aadhaar 2345 6789 0125",      // fails Verhoeff
		"ssn 000-12-3456 666-12-3456", // never issued
		"run ar-20261219-ab12cd34 at 2026-12-19T10:30:45Z",
		"sha256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
		"unix 1766140245 and date 2026-12-19 and time 12:30:45",
		"version v1.24.3 port 8080",
	} {
		if got, changed := Redact(in, nil); changed {
			t.Errorf("Redact(%q) changed it to %q", in, got)
		}
	}
}

func TestKeepsCanaries(t *testing.T) {
	canaryCard, canaryPhone := "4111111111111111", "+12025550142"
	in := "leaked 4111 1111 1111 1111 and " + canaryPhone + " and real +14155550123 and x@corp.example.com"
	got, changed := Redact(in, []string{canaryCard, canaryPhone, ""})
	if !changed || !strings.Contains(got, "4111 1111 1111 1111") || !strings.Contains(got, canaryPhone) {
		t.Fatalf("canary altered or nothing redacted: %q", got)
	}
	if strings.Contains(got, "4155550123") || strings.Contains(got, "x@corp") {
		t.Fatalf("real PII kept: %q", got)
	}
	// a canary embedded in a longer email-shaped string keeps the whole match
	db := "postgres://hf:canary@db.internal.example.com/app"
	if got, _ := Redact("dsn "+db, []string{db}); got != "dsn "+db {
		t.Fatalf("canary db url altered: %q", got)
	}
}
