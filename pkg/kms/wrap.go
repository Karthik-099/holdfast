package kms

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"regexp"
	"strings"
)

// Wrapper wraps AES-256 data keys with a KMS key encryption key (envelope encryption).
type Wrapper struct{ c *client }

// NewWrapper builds a Wrapper for a symmetric KMS key (aws SYMMETRIC_DEFAULT, gcp ENCRYPT_DECRYPT, azure RSA
// key with wrapKey/unwrapKey, vault transit aes256-gcm96). It makes no call; the first DataKey does.
func NewWrapper(ctx context.Context, cfg Config, hc *http.Client) (*Wrapper, error) {
	c, err := newClient(ctx, cfg, hc)
	if err != nil {
		return nil, err
	}
	return &Wrapper{c}, nil
}

// ID names the key encryption key; ciphertexts record a hash of it so a change of key is noticed.
func (w *Wrapper) ID() string { return w.c.cfg.Provider + ":" + w.c.cfg.KeyID }

// DataKey returns a fresh 32-byte data key and its wrapped form.
func (w *Wrapper) DataKey(ctx context.Context) (plain, wrapped []byte, err error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	c := w.c
	if c.cfg.Provider == "aws" {
		var out struct{ Plaintext, CiphertextBlob []byte } // base64 in JSON, decoded by encoding/json
		if err := c.do(ctx, "GenerateDataKey", http.MethodPost, "", map[string]string{"KeyId": c.cfg.KeyID, "KeySpec": "AES_256"}, &out); err != nil {
			return nil, nil, err
		}
		if len(out.Plaintext) != 32 || len(out.CiphertextBlob) == 0 {
			return nil, nil, errors.New("kms aws GenerateDataKey: unexpected response")
		}
		return out.Plaintext, out.CiphertextBlob, nil
	}
	plain = make([]byte, 32)
	if _, err := rand.Read(plain); err != nil {
		return nil, nil, err
	}
	switch c.cfg.Provider {
	case "gcp":
		var out struct{ Ciphertext []byte }
		err = c.do(ctx, "encrypt", http.MethodPost, "/v1/"+c.cfg.KeyID+":encrypt", map[string][]byte{"plaintext": plain}, &out)
		wrapped = out.Ciphertext
	case "azure":
		// pin the current key version first: wrapKey is documented on a versioned key path
		var key struct{ Key struct{ Kid string } }
		if err := c.do(ctx, "getKey", http.MethodGet, c.azurePath("")+"?api-version=7.4", nil, &key); err != nil {
			return nil, nil, err
		}
		var out struct{ Kid, Value string }
		in := map[string]string{"alg": "RSA-OAEP-256", "value": base64.RawURLEncoding.EncodeToString(plain)}
		if err = c.do(ctx, "wrapKey", http.MethodPost, c.azurePath(azureVersion(key.Key.Kid))+"/wrapkey?api-version=7.4", in, &out); err == nil {
			var v []byte
			if v, err = b64url(out.Value); err == nil {
				// remember the key version: unwrapKey must use the same one after the key is rotated
				wrapped = append(append([]byte(azureVersion(out.Kid)), 0), v...)
			}
		}
	case "vault":
		var out struct{ Data struct{ Ciphertext string } }
		err = c.do(ctx, "encrypt", http.MethodPost, c.vaultPath("encrypt"), map[string][]byte{"plaintext": plain}, &out)
		wrapped = []byte(out.Data.Ciphertext)
	}
	if err == nil && len(wrapped) == 0 {
		err = errors.New("kms " + c.cfg.Provider + ": empty wrapped key")
	}
	if err != nil {
		return nil, nil, err
	}
	return plain, wrapped, nil
}

// Unwrap returns the data key inside wrapped.
func (w *Wrapper) Unwrap(ctx context.Context, wrapped []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	c := w.c
	var plain []byte
	var err error
	switch c.cfg.Provider {
	case "aws":
		var out struct{ Plaintext []byte }
		err = c.do(ctx, "Decrypt", http.MethodPost, "", map[string]any{"KeyId": c.cfg.KeyID, "CiphertextBlob": wrapped}, &out)
		plain = out.Plaintext
	case "gcp":
		var out struct{ Plaintext []byte }
		err = c.do(ctx, "decrypt", http.MethodPost, "/v1/"+c.cfg.KeyID+":decrypt", map[string][]byte{"ciphertext": wrapped}, &out)
		plain = out.Plaintext
	case "azure":
		version, v, ok := bytes.Cut(wrapped, []byte{0})
		if !ok || !azureVer.Match(version) {
			return nil, errors.New("kms azure: malformed wrapped key")
		}
		var out struct{ Value string }
		in := map[string]string{"alg": "RSA-OAEP-256", "value": base64.RawURLEncoding.EncodeToString(v)}
		if err = c.do(ctx, "unwrapKey", http.MethodPost, c.azurePath(string(version))+"/unwrapkey?api-version=7.4", in, &out); err == nil {
			plain, err = b64url(out.Value)
		}
	case "vault":
		var out struct{ Data struct{ Plaintext []byte } }
		err = c.do(ctx, "decrypt", http.MethodPost, c.vaultPath("decrypt"), map[string]string{"ciphertext": string(wrapped)}, &out)
		plain = out.Data.Plaintext
	}
	if err != nil {
		return nil, err
	}
	if len(plain) != 32 {
		return nil, errors.New("kms " + c.cfg.Provider + ": unwrapped key is not 32 bytes")
	}
	return plain, nil
}

var azureVer = regexp.MustCompile(`^[0-9A-Za-z]*$`)

// b64url decodes Azure's base64url, with or without padding.
func b64url(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}
