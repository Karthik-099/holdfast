package server

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/Karthik-099/holdfast/internal/config"
	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/kms"
)

// newEvidenceSigner loads the control plane's evidence key (signs evidence packs and audit checkpoints): a KMS key,
// a configured PEM key, or one derived from secrets.encryption_key so every replica signs alike; with none of them,
// a per-process key (dev only: signatures from before a restart no longer match the published key).
func newEvidenceSigner(ctx context.Context, cfg *config.Server, log *slog.Logger) (crypto.Signer, error) {
	ev := cfg.Evidence
	switch {
	case ev.KMS.Enabled():
		k, err := kms.NewSigner(ctx, ev.KMS, nil)
		if err != nil {
			return nil, fmt.Errorf("evidence.kms: %w", err)
		}
		return k, nil
	case ev.SigningKey != "":
		blk, _ := pem.Decode([]byte(ev.SigningKey))
		if blk == nil {
			return nil, errors.New("evidence.signing_key: not PEM")
		}
		k, err := x509.ParseECPrivateKey(blk.Bytes)
		if err != nil {
			pk, perr := x509.ParsePKCS8PrivateKey(blk.Bytes)
			ek, ok := pk.(*ecdsa.PrivateKey)
			if perr != nil || !ok {
				return nil, fmt.Errorf("evidence.signing_key: %w", err)
			}
			k = ek
		}
		if k.Curve != elliptic.P256() {
			return nil, errors.New("evidence.signing_key: not a P-256 key")
		}
		return k, nil
	case cfg.Secrets.EncryptionKey != "":
		seed := sha256.Sum256([]byte("holdfast evidence signing v1\x00" + cfg.Secrets.EncryptionKey))
		for {
			// a scalar outside [1, n-1] (probability ~2^-32) is rehashed
			if k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), seed[:]); err == nil {
				return k, nil
			}
			seed = sha256.Sum256(seed[:])
		}
	}
	log.Warn("no evidence.signing_key, evidence.kms or secrets.encryption_key: evidence key is per process")
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

// evidencePub is the evidence public key; signers here are always ECDSA P-256.
func (s *Server) evidencePub() *ecdsa.PublicKey {
	pub, _ := s.evidenceKey.Public().(*ecdsa.PublicKey)
	return pub
}

// evidenceKeyPEM is GET /api/v1/evidence/key: the public key that verifies packs and checkpoints offline.
func (s *Server) evidenceKeyPEM(w http.ResponseWriter, _ *http.Request) error {
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_, err := w.Write([]byte(evidence.PublicKeyPEM(s.evidencePub())))
	return err
}
