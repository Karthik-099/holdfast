// Package secretbox encrypts integration credentials at rest with AES-256-GCM.
// Each ciphertext is bound to its row (additional data), so it cannot be copied onto another integration.
package secretbox

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
)

const version = 1 // leading byte, leaves room for key rotation

var ErrNoKey = errors.New("secrets.encryption_key (HOLDFAST_ENCRYPTION_KEY) is not set; cannot store credentials")

type Box struct{ aead cipher.AEAD }

// New builds a Box from a base64 32-byte key. An empty key gives a nil Box, whose methods return ErrNoKey.
func New(b64 string) (*Box, error) {
	if b64 == "" {
		return nil, nil
	}
	key, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(key) != 32 {
		return nil, errors.New("encryption key must be 32 bytes, base64")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Box{aead}, nil
}

func (b *Box) Seal(plain, ad []byte) ([]byte, error) {
	if b == nil {
		return nil, ErrNoKey
	}
	out := make([]byte, 1+b.aead.NonceSize(), 1+b.aead.NonceSize()+len(plain)+b.aead.Overhead())
	out[0] = version
	if _, err := rand.Read(out[1:]); err != nil {
		return nil, err
	}
	return b.aead.Seal(out, out[1:], plain, ad), nil //nolint:gosec // G407: the nonce is fresh from crypto/rand above
}

func (b *Box) Open(ct, ad []byte) ([]byte, error) {
	if b == nil {
		return nil, ErrNoKey
	}
	n := b.aead.NonceSize()
	if len(ct) < 1+n || ct[0] != version {
		return nil, errors.New("unsupported ciphertext")
	}
	plain, err := b.aead.Open(nil, ct[1:1+n], ct[1+n:], ad)
	if err != nil {
		return nil, errors.New("decryption failed (wrong key or tampered data)")
	}
	return plain, nil
}
