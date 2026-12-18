// Package secretbox encrypts integration credentials at rest with AES-256-GCM.
// Each ciphertext is bound to its row (additional data), so it cannot be copied onto another integration.
//
// Keys form a keyring: the primary key encrypts, every key decrypts. To rotate, make the new key primary and
// list the old one under secrets.old_encryption_keys; the server re-encrypts stored secrets at start-up
// (Server.RewrapSecrets), after which the old key can be dropped.
package secretbox

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
)

// Ciphertext layouts, told apart by the leading byte:
//
//	v1: 0x01 | nonce(12) | ct+tag          written before key rotation existed; tried against every key
//	v2: 0x02 | key id(4) | nonce(12) | ct+tag   key id = first 4 bytes of SHA-256(key)
const (
	v1     = 1
	v2     = 2
	idSize = 4
)

var ErrNoKey = errors.New("secrets.encryption_key (HOLDFAST_ENCRYPTION_KEY) is not set; cannot store credentials")

type key struct {
	id   [idSize]byte
	aead cipher.AEAD
}

type Box struct{ keys []key } // keys[0] is the primary

// New builds a Box from a base64 32-byte primary key and optional retired keys (decrypt only).
// Each retired entry may itself be a comma-separated list. An empty primary gives a nil Box, whose methods
// return ErrNoKey.
func New(primary string, old ...string) (*Box, error) {
	if primary == "" {
		return nil, nil
	}
	all := []string{primary}
	for _, o := range old {
		for _, k := range strings.Split(o, ",") {
			if k = strings.TrimSpace(k); k != "" {
				all = append(all, k)
			}
		}
	}
	b := &Box{}
	for _, s := range all {
		raw, err := base64.StdEncoding.DecodeString(s)
		if err != nil || len(raw) != 32 {
			return nil, errors.New("encryption key must be 32 bytes, base64")
		}
		block, err := aes.NewCipher(raw)
		if err != nil {
			return nil, err
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(raw)
		var k key
		copy(k.id[:], sum[:idSize])
		k.aead = aead
		b.keys = append(b.keys, k)
	}
	return b, nil
}

// Seal encrypts under the primary key with a fresh random nonce.
func (b *Box) Seal(plain, ad []byte) ([]byte, error) {
	if b == nil {
		return nil, ErrNoKey
	}
	k := b.keys[0]
	hdr := 1 + idSize + k.aead.NonceSize()
	out := make([]byte, hdr, hdr+len(plain)+k.aead.Overhead())
	out[0] = v2
	copy(out[1:], k.id[:])
	if _, err := rand.Read(out[1+idSize:]); err != nil {
		return nil, err
	}
	return k.aead.Seal(out, out[1+idSize:hdr], plain, ad), nil //nolint:gosec // G407: the nonce is fresh from crypto/rand above
}

var errOpen = errors.New("decryption failed (wrong key or tampered data)")

func (b *Box) Open(ct, ad []byte) ([]byte, error) {
	if b == nil {
		return nil, ErrNoKey
	}
	n := b.keys[0].aead.NonceSize()
	switch {
	case len(ct) >= 1+n && ct[0] == v1:
		for _, k := range b.keys {
			if p, err := k.aead.Open(nil, ct[1:1+n], ct[1+n:], ad); err == nil {
				return p, nil
			}
		}
		return nil, errOpen
	case len(ct) >= 1+idSize+n && ct[0] == v2:
		for _, k := range b.keys {
			if bytes.Equal(k.id[:], ct[1:1+idSize]) {
				p, err := k.aead.Open(nil, ct[1+idSize:1+idSize+n], ct[1+idSize+n:], ad)
				if err != nil {
					return nil, errOpen
				}
				return p, nil
			}
		}
		return nil, errors.New("ciphertext was sealed with a key that is not in the keyring")
	}
	return nil, errors.New("unsupported ciphertext")
}

// Current reports whether ct is sealed under the primary key in the current layout, i.e. needs no rewrap.
func (b *Box) Current(ct []byte) bool {
	return b != nil && len(ct) > 1+idSize && ct[0] == v2 && bytes.Equal(ct[1:1+idSize], b.keys[0].id[:])
}
