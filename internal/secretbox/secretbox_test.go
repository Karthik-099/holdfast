package secretbox

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"testing"
)

func TestRoundTripAndBinding(t *testing.T) {
	k := make([]byte, 32)
	rand.Read(k)
	b, err := New(base64.StdEncoding.EncodeToString(k))
	if err != nil {
		t.Fatal(err)
	}
	ct, _ := b.Seal([]byte(`{"client_secret":"s3"}`), []byte("row-1"))
	if p, err := b.Open(ct, []byte("row-1")); err != nil || string(p) != `{"client_secret":"s3"}` {
		t.Fatalf("%s %v", p, err)
	}
	if _, err := b.Open(ct, []byte("row-2")); err == nil {
		t.Fatal("ciphertext must be bound to its row")
	}
	ct[len(ct)-1] ^= 1
	if _, err := b.Open(ct, []byte("row-1")); err == nil {
		t.Fatal("tampering must be detected")
	}
	var nb *Box
	if _, err := nb.Seal(nil, nil); !errors.Is(err, ErrNoKey) {
		t.Fatal("nil box must report missing key")
	}
}
