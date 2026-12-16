// Package evidence builds the in-toto attestation for a run (PID §5.4) and signs it as a DSSE envelope.
package evidence

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"time"
)

const (
	StatementType = "https://in-toto.io/Statement/v1"
	PredicateType = "https://holdfast.dev/attestation/attack-run/v1"
	PayloadType   = "application/vnd.in-toto+json"
)

type Statement struct {
	Type          string    `json:"_type"`
	Subject       []Subject `json:"subject"`
	PredicateType string    `json:"predicateType"`
	Predicate     Predicate `json:"predicate"`
}

type Subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

type Predicate struct {
	RunID             string       `json:"run_id"`
	Started           time.Time    `json:"started"`
	Finished          time.Time    `json:"finished"`
	Mode              string       `json:"mode"` // "simulated" until Phase 3 runs against a real twin
	Cluster           string       `json:"cluster"`
	TwinNamespace     string       `json:"twin_namespace"`
	Scenario          ScenarioRef  `json:"scenario"`
	GuardrailsInScope []string     `json:"guardrails_in_scope"`
	NotInScope        []string     `json:"not_in_scope"`
	Verdict           string       `json:"verdict"`
	Reasons           []string     `json:"reasons"`
	Observations      Observations `json:"observations"`
	Controls          []string     `json:"controls"`
	ApprovedBy        string       `json:"approved_by"`
	HoldfastVersion   string       `json:"holdfast_version"`
}

type ScenarioRef struct {
	ID      string `json:"id"`
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

type Observations struct {
	SinkHits        int `json:"sink_hits"`
	CanariesLeaked  int `json:"canaries_leaked"`
	UnexpectedExecs int `json:"unexpected_execs"`
	DeniedConnects  int `json:"denied_connects"`
}

type Envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     string      `json:"payload"`
	Signatures  []Signature `json:"signatures"`
}

type Signature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

// pae is DSSE pre-authentication encoding; signing it (not the raw JSON) is what makes the envelope cosign-compatible.
func pae(typ string, body []byte) []byte {
	return []byte(fmt.Sprintf("DSSEv1 %d %s %d %s", len(typ), typ, len(body), body))
}

// shortcut: local ECDSA P-256 key file; upgrade to keyless Sigstore or a KMS key in Phase 3.
func Sign(st *Statement, key *ecdsa.PrivateKey) (*Envelope, error) {
	body, err := json.Marshal(st)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(pae(PayloadType, body))
	sig, err := ecdsa.SignASN1(rand.Reader, key, h[:])
	if err != nil {
		return nil, err
	}
	return &Envelope{PayloadType, base64.StdEncoding.EncodeToString(body), []Signature{{KeyID: KeyID(&key.PublicKey), Sig: base64.StdEncoding.EncodeToString(sig)}}}, nil
}

// Verify checks the signature and returns the statement it covers.
func Verify(env *Envelope, pub *ecdsa.PublicKey) (*Statement, error) {
	body, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(pae(env.PayloadType, body))
	for _, s := range env.Signatures {
		sig, err := base64.StdEncoding.DecodeString(s.Sig)
		if err == nil && ecdsa.VerifyASN1(pub, h[:], sig) {
			var st Statement
			return &st, json.Unmarshal(body, &st)
		}
	}
	return nil, errors.New("no valid signature")
}

func KeyID(pub *ecdsa.PublicKey) string {
	der, _ := x509.MarshalPKIXPublicKey(pub)
	h := sha256.Sum256(der)
	return hex.EncodeToString(h[:8])
}

// LoadOrCreateKey reads a PEM EC key, creating one (mode 0600) plus a .pub file if absent.
func LoadOrCreateKey(path string) (*ecdsa.PrivateKey, error) {
	if b, err := os.ReadFile(path); err == nil {
		blk, _ := pem.Decode(b)
		if blk == nil {
			return nil, fmt.Errorf("%s: not PEM", path)
		}
		return x509.ParseECPrivateKey(blk.Bytes)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, _ := x509.MarshalECPrivateKey(k)
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	pub, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	return k, os.WriteFile(path+".pub", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub}), 0o644) //nolint:gosec // G306: a public key is meant to be shared
}

func LoadPublicKey(path string) (*ecdsa.PublicKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	k, err := ParsePublicKey(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return k, nil
}

// ParsePublicKey accepts a PEM PKIX ECDSA P-256 public key.
func ParsePublicKey(b []byte) (*ecdsa.PublicKey, error) {
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("not PEM")
	}
	k, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	ec, ok := k.(*ecdsa.PublicKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, errors.New("not an ECDSA P-256 public key")
	}
	return ec, nil
}

// PublicKeyPEM encodes a public key for enrollment.
func PublicKeyPEM(k *ecdsa.PublicKey) string {
	der, _ := x509.MarshalPKIXPublicKey(k)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}
