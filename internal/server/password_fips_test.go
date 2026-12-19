package server

import (
	"strings"
	"testing"
)

func TestPasswordHashFormats(t *testing.T) {
	defer func(f func() bool) { useFIPSHash = f }(useFIPSHash)
	for _, fips := range []bool{false, true} {
		useFIPSHash = func() bool { return fips }
		h := argonHash("correct horse battery")
		if want := map[bool]string{false: "$argon2id$", true: "$pbkdf2-sha256$i=600000$"}[fips]; !strings.HasPrefix(h, want) {
			t.Fatalf("fips=%v: hash %q, want prefix %q", fips, h, want)
		}
		if ok, rehash := checkPassword(h, "correct horse battery"); !ok || rehash {
			t.Fatalf("fips=%v: own hash ok=%v rehash=%v", fips, ok, rehash)
		}
		if ok, _ := checkPassword(h, "wrong"); ok {
			t.Fatalf("fips=%v: wrong password accepted", fips)
		}
	}
	// a hash in the other format still verifies, and asks to be rewritten in the current one
	useFIPSHash = func() bool { return false }
	pb := pbkdf2Hash("pw-123456789")
	useFIPSHash = func() bool { return true }
	ar := argon2idHash("pw-123456789")
	if ok, rehash := checkPassword(ar, "pw-123456789"); !ok || !rehash {
		t.Fatalf("argon2id under fips: ok=%v rehash=%v", ok, rehash)
	}
	useFIPSHash = func() bool { return false }
	if ok, rehash := checkPassword(pb, "pw-123456789"); !ok || !rehash {
		t.Fatalf("pbkdf2 outside fips: ok=%v rehash=%v", ok, rehash)
	}
	for _, bad := range []string{
		"$pbkdf2-sha256$i=99999999$c2FsdHNhbHRzYWx0c2FsdA$" + strings.Repeat("A", 43), // iteration bomb
		"$pbkdf2-sha256$i=0$c2FsdHNhbHRzYWx0c2FsdA$" + strings.Repeat("A", 43),
		"$pbkdf2-sha256$600000$c2FsdA$AAAA",
		"$pbkdf2-sha256$i=1000$c2FsdA$" + strings.Repeat("A", 43), // salt too short
	} {
		if ok, _ := checkPassword(bad, "x"); ok {
			t.Fatalf("malformed hash accepted: %s", bad)
		}
	}
}
