// Package jobsign signs leased runs on the control plane and verifies them on the runner, so a runner only
// executes what the control plane issued: the scenario version, target, egress policy, live configuration and
// approvers it approved, before the job expires. Ed25519 (FIPS 186-5).
package jobsign

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/internal/runnerapi"
)

const (
	// domain separation: a job signature can never pass as a key-set signature, nor a v1 job as a v2 one
	jobDomainV1 = "holdfast-job-v1\n"
	jobDomain   = "holdfast-job-v2\n"
	setDomain   = "holdfast-keyset-v1\n"
	// Version is the job payload version this package signs when the job carries a nonce. A runner advertises it in
	// LeaseRequest.JobSigning; the control plane signs v1 (no nonce) only for runners that do not (the transition).
	Version = 2
	// MaxKeys is how many keys a runner pins: the current one and the one being rotated out.
	MaxKeys = 2
	// Skew is the clock difference a job's validity window tolerates.
	Skew = 2 * time.Minute
)

// Payload is what the control plane signs. The runner checks every field against the job it is about to run.
type Payload struct {
	RunID             string    `json:"run_id"`
	ClusterID         string    `json:"cluster_id"`
	ScenarioID        string    `json:"scenario_id"`
	ScenarioSHA256    string    `json:"scenario_sha256"`
	AgentID           string    `json:"agent_id,omitempty"`
	Target            string    `json:"target"`
	EgressAllow       []string  `json:"egress_allow"`
	LiveSHA256        string    `json:"live_sha256,omitempty"` // live configuration incl. network policy, sandbox, environment
	Approvers         []string  `json:"approvers"`
	RequiredApprovals int       `json:"required_approvals"`
	ChangeRef         string    `json:"change_ref,omitempty"`
	Attempt           int       `json:"attempt"`
	IssuedAt          time.Time `json:"issued_at"`
	ExpiresAt         time.Time `json:"expires_at"`
	KeyID             string    `json:"key_id"`
	// Nonce (v2) is 128 random bits, base64url, new for every lease: a runner executes each nonce at most once.
	// Empty means a v1 payload, which has no replay protection.
	Nonce string `json:"nonce,omitempty"`
}

// NewNonce returns a fresh job nonce: 128 random bits, base64url without padding.
func NewNonce() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b) // crypto/rand.Read never fails (Go 1.24+)
	return base64.RawURLEncoding.EncodeToString(b)
}

// ValidNonce reports whether n has the form NewNonce produces.
func ValidNonce(n string) bool {
	b, err := base64.RawURLEncoding.DecodeString(n)
	return err == nil && len(b) == 16
}

// KeyID names a public key: the first 16 hex digits of its SHA-256.
func KeyID(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return hex.EncodeToString(h[:8])
}

// ParsePrivateKey reads a 32-byte seed (base64) or a PKCS#8 PEM Ed25519 private key.
func ParsePrivateKey(s string) (ed25519.PrivateKey, error) {
	s = strings.TrimSpace(s)
	if b, _ := pem.Decode([]byte(s)); b != nil {
		k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
		if err != nil {
			return nil, err
		}
		if ek, ok := k.(ed25519.PrivateKey); ok {
			return ek, nil
		}
		return nil, errors.New("PEM key is not Ed25519")
	}
	seed, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("want a base64 32-byte Ed25519 seed or a PKCS#8 PEM key")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// LiveDigest hashes a job's live configuration as it travels on the wire.
func LiveDigest(live any) string {
	if live == nil {
		return ""
	}
	b, _ := json.Marshal(live)
	if string(b) == "null" {
		return ""
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Signer holds the current signing key and, during a rotation, the previous one (only to endorse the key set).
type Signer struct {
	key  ed25519.PrivateKey
	Keys runnerapi.KeySet
}

func NewSigner(current ed25519.PrivateKey, previous ...ed25519.PrivateKey) *Signer {
	all := append([]ed25519.PrivateKey{current}, previous...)
	all = all[:min(len(all), MaxKeys)]
	s := &Signer{key: current}
	for _, k := range all {
		pub := k.Public().(ed25519.PublicKey)
		s.Keys.Keys = append(s.Keys.Keys, runnerapi.JobKey{KeyID: KeyID(pub), PublicKey: base64.StdEncoding.EncodeToString(pub)})
	}
	msg := setMessage(s.Keys.Keys)
	for _, k := range all {
		s.Keys.Signatures = append(s.Keys.Signatures, runnerapi.KeySig{KeyID: KeyID(k.Public().(ed25519.PublicKey)),
			Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(k, msg))})
	}
	return s
}

func setMessage(keys []runnerapi.JobKey) []byte {
	b, _ := json.Marshal(keys)
	return append([]byte(setDomain), b...)
}

// Sign fills p.KeyID and returns the signed form of the job: v2 when p carries a nonce, otherwise v1 (only for
// runners that do not advertise v2).
func (s *Signer) Sign(p *Payload) *runnerapi.SignedJob {
	p.KeyID = KeyID(s.key.Public().(ed25519.PublicKey))
	p.Approvers = slices.Clone(p.Approvers)
	slices.Sort(p.Approvers)
	if p.EgressAllow == nil {
		p.EgressAllow = []string{}
	}
	b, _ := json.Marshal(p)
	domain := jobDomain
	if p.Nonce == "" {
		domain = jobDomainV1
	}
	return &runnerapi.SignedJob{Payload: base64.StdEncoding.EncodeToString(b), KeyID: p.KeyID,
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(s.key, append([]byte(domain), b...)))}
}

// Pinned is the set of public keys a runner trusts, by key id.
type Pinned map[string]ed25519.PublicKey

// PinnedFrom decodes the keys of a key set without checking its signatures (enrolment, or trust on first use).
func PinnedFrom(set *runnerapi.KeySet) (Pinned, error) {
	if set == nil || len(set.Keys) == 0 || len(set.Keys) > MaxKeys {
		return nil, fmt.Errorf("a key set has 1-%d keys", MaxKeys)
	}
	out := Pinned{}
	for _, k := range set.Keys {
		b, err := base64.StdEncoding.DecodeString(k.PublicKey)
		if err != nil || len(b) != ed25519.PublicKeySize || KeyID(b) != k.KeyID {
			return nil, fmt.Errorf("key %q is not a valid Ed25519 public key", k.KeyID)
		}
		out[k.KeyID] = ed25519.PublicKey(b)
	}
	return out, nil
}

// Endorsed returns the keys of set if one of the pinned keys signed it: how a pinned runner follows a rotation.
func (p Pinned) Endorsed(set *runnerapi.KeySet) (Pinned, error) {
	next, err := PinnedFrom(set)
	if err != nil {
		return nil, err
	}
	msg := setMessage(set.Keys)
	for _, sig := range set.Signatures {
		pub, ok := p[sig.KeyID]
		b, err := base64.StdEncoding.DecodeString(sig.Signature)
		if ok && err == nil && ed25519.Verify(pub, msg, b) {
			return next, nil
		}
	}
	return nil, errors.New("key set is not signed by a pinned key")
}

// Encode lists the pinned keys as base64 strings (for storage).
func (p Pinned) Encode() []string {
	out := make([]string, 0, len(p))
	for _, k := range p {
		out = append(out, base64.StdEncoding.EncodeToString(k))
	}
	slices.Sort(out)
	return out
}

// Decode reads keys stored by Encode.
func Decode(keys []string) Pinned {
	out := Pinned{}
	for _, s := range keys {
		if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) == ed25519.PublicKeySize {
			out[KeyID(b)] = ed25519.PublicKey(b)
		}
	}
	return out
}

// Verify checks the job's signature against the pinned keys, its validity window, and that every signed field
// matches what the job will actually run. It returns the verified payload. A v2 payload always has a valid
// Nonce; a v1 payload (an older control plane) has none, and the caller decides whether it may run.
func (p Pinned) Verify(j *runnerapi.Job, clusterID, scenarioID string, now time.Time) (*Payload, error) {
	if j.Signed == nil {
		return nil, errors.New("job is not signed")
	}
	pub, ok := p[j.Signed.KeyID]
	if !ok {
		return nil, fmt.Errorf("job signed by unknown key %q", j.Signed.KeyID)
	}
	body, err1 := base64.StdEncoding.DecodeString(j.Signed.Payload)
	sig, err2 := base64.StdEncoding.DecodeString(j.Signed.Signature)
	if err1 != nil || err2 != nil {
		return nil, errors.New("job signature does not verify")
	}
	v2 := ed25519.Verify(pub, append([]byte(jobDomain), body...), sig)
	if !v2 && !ed25519.Verify(pub, append([]byte(jobDomainV1), body...), sig) {
		return nil, errors.New("job signature does not verify")
	}
	var pl Payload
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&pl); err != nil {
		return nil, fmt.Errorf("signed payload: %w", err)
	}
	egress := j.EgressAllow
	if egress == nil {
		egress = []string{}
	}
	switch {
	case pl.KeyID != j.Signed.KeyID:
		return nil, errors.New("signed key id mismatch")
	case v2 && !ValidNonce(pl.Nonce), !v2 && pl.Nonce != "":
		return nil, errors.New("job nonce missing or malformed for its payload version")
	case now.Before(pl.IssuedAt.Add(-Skew)):
		return nil, errors.New("job issued in the future")
	case !now.Before(pl.ExpiresAt.Add(Skew)):
		return nil, fmt.Errorf("job expired at %s", pl.ExpiresAt.UTC().Format(time.RFC3339))
	case pl.RunID != j.RunID, pl.ClusterID != clusterID, pl.ScenarioSHA256 != j.ScenarioSHA256, pl.ScenarioID != scenarioID,
		pl.Target != j.Target, pl.AgentID != j.AgentID, pl.Attempt != j.Attempt, !slices.Equal(pl.EgressAllow, egress),
		pl.LiveSHA256 != LiveDigest(j.Live), pl.Nonce != j.Nonce:
		return nil, errors.New("job does not match its signed payload")
	case len(pl.Approvers) < pl.RequiredApprovals:
		return nil, fmt.Errorf("job has %d approvals, policy required %d", len(pl.Approvers), pl.RequiredApprovals)
	}
	return &pl, nil
}
