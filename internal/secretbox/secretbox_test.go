package secretbox

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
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

func newKey() string {
	k := make([]byte, 32)
	rand.Read(k)
	return base64.StdEncoding.EncodeToString(k)
}

// sealV1 writes the pre-keyring layout, to prove stored secrets from older versions still open.
func sealV1(b64 string, plain, ad []byte) []byte {
	raw, _ := base64.StdEncoding.DecodeString(b64)
	block, _ := aes.NewCipher(raw)
	aead, _ := cipher.NewGCM(block)
	out := make([]byte, 1+aead.NonceSize())
	out[0] = 1
	rand.Read(out[1:])
	return aead.Seal(out, out[1:], plain, ad)
}

func TestKeyRotation(t *testing.T) {
	oldK, newK := newKey(), newKey()
	before, _ := New(oldK)
	ct, _ := before.Seal([]byte("s3"), []byte("row"))
	legacy := sealV1(oldK, []byte("legacy"), []byte("row"))

	after, err := New(newK, oldK)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := after.Open(ct, []byte("row")); err != nil || string(p) != "s3" {
		t.Fatalf("old key must still decrypt: %s %v", p, err)
	}
	if p, err := after.Open(legacy, []byte("row")); err != nil || string(p) != "legacy" {
		t.Fatalf("v1 ciphertext must still decrypt: %s %v", p, err)
	}
	if after.Current(ct) || after.Current(legacy) {
		t.Fatal("ciphertexts under a retired key must be reported for rewrap")
	}
	fresh, _ := after.Seal([]byte("s3"), []byte("row"))
	if !after.Current(fresh) {
		t.Fatal("new ciphertexts are sealed with the primary key")
	}
	if _, err := before.Open(fresh, []byte("row")); err == nil {
		t.Fatal("a keyring without the new key must not open it")
	}
	a, _ := after.Seal([]byte("x"), nil)
	b, _ := after.Seal([]byte("x"), nil)
	if string(a) == string(b) {
		t.Fatal("nonces must be random")
	}
	if _, err := New(newK, "not-base64!"); err == nil {
		t.Fatal("a malformed retired key must be refused")
	}
}

func FuzzOpen(f *testing.F) {
	b, _ := New(newKey(), newKey())
	ct, _ := b.Seal([]byte("secret"), []byte("ad"))
	f.Add(ct)
	f.Add([]byte{1})
	f.Add([]byte{2, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, in []byte) {
		_, _ = b.Open(in, []byte("ad")) // must never panic
		_ = b.Current(in)
	})
}

// localKEK stands in for a KMS: it wraps data keys with its own AES key and counts unwraps.
type localKEK struct {
	id      string
	aead    cipher.AEAD
	unwraps int
}

func newLocalKEK(id string) *localKEK {
	k := make([]byte, 32)
	rand.Read(k)
	block, _ := aes.NewCipher(k)
	aead, _ := cipher.NewGCM(block)
	return &localKEK{id: id, aead: aead}
}

func (l *localKEK) ID() string { return l.id }

func (l *localKEK) DataKey(context.Context) ([]byte, []byte, error) {
	p := make([]byte, 32)
	rand.Read(p)
	n := make([]byte, 12)
	rand.Read(n)
	return p, l.aead.Seal(n, n, p, nil), nil
}

func (l *localKEK) Unwrap(_ context.Context, w []byte) ([]byte, error) {
	l.unwraps++
	if len(w) < 12 {
		return nil, errors.New("short")
	}
	return l.aead.Open(nil, w[:12], w[12:], nil)
}

func TestKMSMigration(t *testing.T) {
	ctx := context.Background()
	oldK, olderK := newKey(), newKey()
	static, _ := New(oldK, olderK)
	v2ct, _ := static.Seal([]byte("v2"), []byte("row"))
	v1ct := sealV1(olderK, []byte("v1"), []byte("row"))

	kek := newLocalKEK("vault:hf")
	b, err := NewKMS(ctx, kek, oldK, olderK)
	if err != nil {
		t.Fatal(err)
	}
	// the RewrapSecrets loop: anything not Current is opened and re-sealed
	for _, ct := range [][]byte{v1ct, v2ct} {
		if b.Current(ct) {
			t.Fatal("static-key ciphertext must not be current under KMS")
		}
		p, err := b.Open(ct, []byte("row"))
		if err != nil {
			t.Fatal(err)
		}
		nct, err := b.Seal(p, []byte("row"))
		if err != nil || !b.Current(nct) || nct[0] != v3 {
			t.Fatalf("rewrap: %v", err)
		}
		if q, err := b.Open(nct, []byte("row")); err != nil || string(q) != string(p) {
			t.Fatalf("reopen: %v", err)
		}
		if _, err := b.Open(nct, []byte("other-row")); err == nil {
			t.Fatal("KMS ciphertexts stay bound to their row")
		}
	}
	if kek.unwraps != 0 {
		t.Fatal("own data key must not need the KMS")
	}

	// another replica's data key: unwrapped once, then cached
	other, _ := NewKMS(ctx, kek)
	oct, _ := other.Seal([]byte("x"), []byte("row"))
	for range 3 {
		if p, err := b.Open(oct, []byte("row")); err != nil || string(p) != "x" {
			t.Fatal(err)
		}
	}
	if kek.unwraps != 1 || !b.Current(oct) {
		t.Fatalf("unwraps=%d", kek.unwraps)
	}
	tampered := append([]byte{}, oct...)
	tampered[1+idSize+2] ^= 1 // inside the wrapped data key
	if _, err := b.Open(tampered, []byte("row")); err == nil {
		t.Fatal("tampered wrapped key must fail")
	}

	// a different KMS key, or no KMS at all, refuses v3 and treats it as not current
	moved, _ := NewKMS(ctx, newLocalKEK("vault:other"))
	if moved.Current(oct) {
		t.Fatal("ciphertext under another KMS key is not current")
	}
	if _, err := moved.Open(oct, []byte("row")); err == nil {
		t.Fatal("other KMS key must not open")
	}
	if _, err := static.Open(oct, []byte("row")); err == nil || static.Current(oct) {
		t.Fatal("static box cannot open KMS ciphertexts")
	}
	if _, err := b.Open(append(append([]byte{v3}, b.kekID[:]...), 0xff, 0xff, 1), nil); err == nil {
		t.Fatal("truncated v3 must fail")
	}
}
