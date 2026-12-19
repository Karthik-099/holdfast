// Package secretbox encrypts integration credentials at rest with AES-256-GCM.
// Each ciphertext is bound to its row (additional data), so it cannot be copied onto another integration.
//
// Keys form a keyring: the primary key encrypts, every key decrypts. To rotate, make the new key primary and
// list the old one under secrets.old_encryption_keys; the server re-encrypts stored secrets at start-up
// (Server.RewrapSecrets), after which the old key can be dropped.
//
// With secrets.kms the key encryption key lives in a KMS (NewKMS): each process makes one data key, the KMS wraps
// it, and the wrapped key travels in every ciphertext's header; static keys then only decrypt.
package secretbox

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// Ciphertext layouts, told apart by the leading byte:
//
//	v1: 0x01 | nonce(12) | ct+tag          written before key rotation existed; tried against every key
//	v2: 0x02 | key id(4) | nonce(12) | ct+tag   key id = first 4 bytes of SHA-256(key)
//	v3: 0x03 | KEK id(4) | len(2) | wrapped data key | nonce(12) | ct+tag   KMS envelope; KEK id = first 4 bytes
//	    of SHA-256(KEK.ID())
const (
	v1        = 1
	v2        = 2
	v3        = 3
	idSize    = 4
	nonceSize = 12
	maxDEKs   = 1024 // unwrapped data keys cached per process
)

var ErrNoKey = errors.New("secrets.encryption_key (HOLDFAST_ENCRYPTION_KEY) is not set; cannot store credentials")

type key struct {
	id   [idSize]byte
	aead cipher.AEAD
}

// KEK wraps data keys in a KMS (envelope encryption); *kms.Wrapper implements it.
type KEK interface {
	ID() string
	DataKey(ctx context.Context) (plain, wrapped []byte, err error)
	Unwrap(ctx context.Context, wrapped []byte) ([]byte, error)
}

type Box struct {
	keys []key // static keys; keys[0] is the primary unless kek is set, when they only decrypt

	kek     KEK
	kekID   [idSize]byte
	wrapped []byte                 // this process's data key, wrapped; every Seal uses it
	mu      sync.Mutex             // guards deks
	deks    map[string]cipher.AEAD // by wrapped data key
}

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
		aead, err := gcm(raw)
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

// NewKMS builds a Box that seals under a data key wrapped by kek, generated now (one KMS call). Static keys
// (base64, comma-separated lists allowed) only decrypt, so secrets stored before KMS was enabled still open and
// RewrapSecrets moves them under the KMS key.
func NewKMS(ctx context.Context, kek KEK, static ...string) (*Box, error) {
	b := &Box{}
	var list []string
	for _, k := range strings.Split(strings.Join(static, ","), ",") {
		if k = strings.TrimSpace(k); k != "" {
			list = append(list, k)
		}
	}
	if len(list) > 0 {
		sb, err := New(list[0], list[1:]...)
		if err != nil {
			return nil, err
		}
		b.keys = sb.keys
	}
	plain, wrapped, err := kek.DataKey(ctx)
	if err != nil {
		return nil, err
	}
	if len(wrapped) > 0xffff {
		return nil, errors.New("wrapped data key too long")
	}
	aead, err := gcm(plain)
	clear(plain)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(kek.ID()))
	copy(b.kekID[:], sum[:idSize])
	b.kek, b.wrapped, b.deks = kek, wrapped, map[string]cipher.AEAD{string(wrapped): aead}
	return b, nil
}

func gcm(raw []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(raw)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// dek returns the cipher for a wrapped data key, unwrapping it through the KMS on a cache miss.
func (b *Box) dek(wrapped []byte) (cipher.AEAD, error) {
	b.mu.Lock()
	a := b.deks[string(wrapped)]
	b.mu.Unlock()
	if a != nil {
		return a, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	plain, err := b.kek.Unwrap(ctx, wrapped)
	if err != nil {
		return nil, fmt.Errorf("unwrap data key: %w", err)
	}
	a, err = gcm(plain)
	clear(plain)
	if err != nil {
		return nil, err
	}
	b.mu.Lock()
	if len(b.deks) >= maxDEKs { // shortcut: drop the whole cache when full; fine for a few replicas' keys
		own := b.deks[string(b.wrapped)]
		b.deks = map[string]cipher.AEAD{string(b.wrapped): own}
	}
	b.deks[string(wrapped)] = a
	b.mu.Unlock()
	return a, nil
}

// Seal encrypts under the primary key with a fresh random nonce.
func (b *Box) Seal(plain, ad []byte) ([]byte, error) {
	if b == nil {
		return nil, ErrNoKey
	}
	if b.kek != nil {
		aead, err := b.dek(b.wrapped)
		if err != nil {
			return nil, err
		}
		hdr := 1 + idSize + 2 + len(b.wrapped) + nonceSize
		out := make([]byte, hdr, hdr+len(plain)+aead.Overhead())
		out[0] = v3
		copy(out[1:], b.kekID[:])
		binary.BigEndian.PutUint16(out[1+idSize:], uint16(len(b.wrapped))) //nolint:gosec // G115: bounded in NewKMS
		copy(out[1+idSize+2:], b.wrapped)
		if _, err := rand.Read(out[hdr-nonceSize : hdr]); err != nil {
			return nil, err
		}
		return aead.Seal(out, out[hdr-nonceSize:hdr], plain, ad), nil //nolint:gosec // G407: the nonce is fresh from crypto/rand above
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
	n := nonceSize
	switch {
	case len(ct) >= 1+idSize+2 && ct[0] == v3:
		if b.kek == nil || !bytes.Equal(ct[1:1+idSize], b.kekID[:]) {
			return nil, errors.New("ciphertext was sealed with a KMS key that is not configured (secrets.kms)")
		}
		w := int(binary.BigEndian.Uint16(ct[1+idSize:]))
		hdr := 1 + idSize + 2 + w + n
		if w == 0 || len(ct) < hdr {
			return nil, errors.New("unsupported ciphertext")
		}
		aead, err := b.dek(ct[1+idSize+2 : hdr-n])
		if err != nil {
			return nil, err
		}
		p, err := aead.Open(nil, ct[hdr-n:hdr], ct[hdr:], ad)
		if err != nil {
			return nil, errOpen
		}
		return p, nil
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
// With a KMS key, that is any v3 ciphertext under the same KMS key, whichever replica's data key sealed it.
func (b *Box) Current(ct []byte) bool {
	if b != nil && b.kek != nil {
		return len(ct) > 1+idSize && ct[0] == v3 && bytes.Equal(ct[1:1+idSize], b.kekID[:])
	}
	return b != nil && len(ct) > 1+idSize && ct[0] == v2 && bytes.Equal(ct[1:1+idSize], b.keys[0].id[:])
}
