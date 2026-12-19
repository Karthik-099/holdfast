package kms

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"strconv"
	"strings"

	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/cryptobyte/asn1"
)

type signer struct {
	c       *client
	pub     *ecdsa.PublicKey
	version string // azure / vault: the key version pub belongs to; signing is pinned to it
}

// NewSigner returns a crypto.Signer over an ECDSA P-256 KMS key (aws ECC_NIST_P256 SIGN_VERIFY, gcp
// EC_SIGN_P256_SHA256 key version, azure EC P-256, vault transit ecdsa-p256). It fetches the public key now, so a
// wrong key or missing permission fails at start-up. Sign accepts SHA-256 digests only and returns ASN.1 DER.
// hc may be nil (a 30s-timeout client).
func NewSigner(ctx context.Context, cfg Config, hc *http.Client) (crypto.Signer, error) {
	c, err := newClient(ctx, cfg, hc)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	s := &signer{c: c}
	var pub any
	switch cfg.Provider {
	case "aws":
		var out struct {
			PublicKey []byte
			KeySpec   string
		}
		if err = c.do(ctx, "GetPublicKey", http.MethodPost, "", map[string]string{"KeyId": cfg.KeyID}, &out); err == nil {
			pub, err = x509.ParsePKIXPublicKey(out.PublicKey)
		}
	case "gcp":
		if !strings.Contains(cfg.KeyID, "/cryptoKeyVersions/") {
			return nil, errors.New("kms gcp signing: key_id must name a key version (.../cryptoKeyVersions/N)")
		}
		var out struct{ Pem string }
		if err = c.do(ctx, "getPublicKey", http.MethodGet, "/v1/"+cfg.KeyID+"/publicKey", nil, &out); err == nil {
			pub, err = parsePEM(out.Pem)
		}
	case "azure":
		var out struct {
			Key struct{ Kid, Kty, Crv, X, Y string }
		}
		if err = c.do(ctx, "getKey", http.MethodGet, c.azurePath("")+"?api-version=7.4", nil, &out); err == nil {
			s.version = azureVersion(out.Key.Kid)
			pub, err = jwkP256(out.Key.Kty, out.Key.Crv, out.Key.X, out.Key.Y)
		}
	case "vault":
		var out struct {
			Data struct {
				LatestVersion int `json:"latest_version"`
				Keys          map[string]struct {
					PublicKey string `json:"public_key"`
				}
			}
		}
		if err = c.do(ctx, "readKey", http.MethodGet, c.vaultPath("keys"), nil, &out); err == nil {
			s.version = strconv.Itoa(out.Data.LatestVersion)
			pub, err = parsePEM(out.Data.Keys[s.version].PublicKey)
		}
	}
	if err != nil {
		return nil, err
	}
	ec, ok := pub.(*ecdsa.PublicKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, errors.New("kms " + cfg.Provider + ": signing key is not ECDSA P-256")
	}
	s.pub = ec
	return s, nil
}

func (s *signer) Public() crypto.PublicKey { return s.pub }

// Sign signs a SHA-256 digest. crypto.Signer carries no context, so each call is bounded by its own timeout.
func (s *signer) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil || opts.HashFunc() != crypto.SHA256 || len(digest) != 32 {
		return nil, errors.New("kms: only SHA-256 digests can be signed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	c := s.c
	var sig []byte
	var err error
	switch c.cfg.Provider {
	case "aws":
		var out struct{ Signature []byte }
		in := map[string]any{"KeyId": c.cfg.KeyID, "Message": digest, "MessageType": "DIGEST", "SigningAlgorithm": "ECDSA_SHA_256"}
		err = c.do(ctx, "Sign", http.MethodPost, "", in, &out)
		sig = out.Signature
	case "gcp":
		var out struct{ Signature []byte }
		in := map[string]any{"digest": map[string][]byte{"sha256": digest}}
		err = c.do(ctx, "asymmetricSign", http.MethodPost, "/v1/"+c.cfg.KeyID+":asymmetricSign", in, &out)
		sig = out.Signature
	case "azure":
		var out struct{ Value string }
		in := map[string]string{"alg": "ES256", "value": base64.RawURLEncoding.EncodeToString(digest)}
		if err = c.do(ctx, "sign", http.MethodPost, c.azurePath(s.version)+"/sign?api-version=7.4", in, &out); err == nil {
			var raw []byte
			if raw, err = b64url(out.Value); err == nil {
				sig, err = rawToDER(raw)
			}
		}
	case "vault":
		var out struct{ Data struct{ Signature string } }
		v, _ := strconv.Atoi(s.version)
		in := map[string]any{"input": digest, "prehashed": true, "hash_algorithm": "sha2-256", "marshaling_algorithm": "asn1", "key_version": v}
		if err = c.do(ctx, "sign", http.MethodPost, c.vaultPath("sign"), in, &out); err == nil {
			sig, err = vaultSig(out.Data.Signature)
		}
	}
	if err != nil {
		return nil, err
	}
	// a signature from a different key than Public() would make evidence unverifiable: refuse it here
	if !ecdsa.VerifyASN1(s.pub, digest, sig) {
		return nil, errors.New("kms " + c.cfg.Provider + ": signature does not verify with the key's public key")
	}
	return sig, nil
}

func parsePEM(s string) (any, error) {
	b, _ := pem.Decode([]byte(s))
	if b == nil {
		return nil, errors.New("kms: public key is not PEM")
	}
	return x509.ParsePKIXPublicKey(b.Bytes)
}

func jwkP256(kty, crv, x, y string) (*ecdsa.PublicKey, error) {
	if kty != "EC" && kty != "EC-HSM" || crv != "P-256" {
		return nil, errors.New("kms azure: key is not EC P-256")
	}
	xb, err := b64url(x)
	if err != nil {
		return nil, err
	}
	yb, err := b64url(y)
	if err != nil || len(xb) != 32 || len(yb) != 32 {
		return nil, errors.New("kms azure: malformed EC key")
	}
	// round-trip through the uncompressed encoding so off-curve points are rejected
	pk, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, xb...), yb...))
	if err != nil {
		return nil, errors.New("kms azure: malformed EC key")
	}
	return pk, nil
}

// rawToDER converts a JWS-style r||s ECDSA signature (Azure) to ASN.1 DER.
func rawToDER(raw []byte) ([]byte, error) {
	if len(raw) != 64 {
		return nil, errors.New("kms azure: ES256 signature must be 64 bytes")
	}
	var b cryptobyte.Builder
	b.AddASN1(asn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1BigInt(new(big.Int).SetBytes(raw[:32]))
		b.AddASN1BigInt(new(big.Int).SetBytes(raw[32:]))
	})
	return b.Bytes()
}

// vaultSig decodes "vault:v<N>:<base64>".
func vaultSig(s string) ([]byte, error) {
	parts := strings.SplitN(s, ":", 3)
	if len(parts) != 3 || parts[0] != "vault" || !strings.HasPrefix(parts[1], "v") {
		return nil, errors.New("kms vault: malformed signature")
	}
	return base64.StdEncoding.DecodeString(parts[2])
}
