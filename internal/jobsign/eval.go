package jobsign

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/Karthik-099/holdfast/internal/runnerapi"
)

// evalDomain separates eval job signatures from run jobs and key sets: neither can pass as the other.
const evalDomain = "holdfast-eval-job-v2\n"

// EvalPayload is what the control plane signs for an eval job. Like v2 run jobs it always carries a nonce.
type EvalPayload struct {
	JobID        string    `json:"job_id"`
	ClusterID    string    `json:"cluster_id"`
	SuiteID      string    `json:"suite_id"`
	SuiteSHA256  string    `json:"suite_sha256"`
	AgentID      string    `json:"agent_id"`
	TargetSHA256 string    `json:"target_sha256"`
	Mode         string    `json:"mode"`
	Repeats      int       `json:"repeats"`
	Seed         int64     `json:"seed"`
	Concurrency  int       `json:"concurrency"`
	Metrics      []string  `json:"metrics"`
	Attempt      int       `json:"attempt"`
	IssuedAt     time.Time `json:"issued_at"`
	ExpiresAt    time.Time `json:"expires_at"`
	KeyID        string    `json:"key_id"`
	Nonce        string    `json:"nonce"`
}

// EvalPayloadOf builds the payload for j; the caller sets the validity window.
func EvalPayloadOf(j *runnerapi.EvalJob, clusterID string) EvalPayload {
	return EvalPayload{JobID: j.ID, ClusterID: clusterID, SuiteID: j.SuiteID, SuiteSHA256: j.SuiteSHA256, AgentID: j.AgentID,
		TargetSHA256: LiveDigest(j.Target), Mode: j.Mode, Repeats: j.Repeats, Seed: j.Seed, Concurrency: j.Concurrency,
		Metrics: slices.Clone(j.Metrics), Attempt: j.Attempt, Nonce: j.Nonce}
}

// SignEval signs an eval job payload; p must carry a nonce.
func (s *Signer) SignEval(p *EvalPayload) (*runnerapi.SignedJob, error) {
	if !ValidNonce(p.Nonce) {
		return nil, errors.New("eval job needs a nonce")
	}
	p.KeyID = KeyID(s.key.Public().(ed25519.PublicKey))
	if p.Metrics == nil {
		p.Metrics = []string{}
	}
	b, _ := json.Marshal(p)
	return &runnerapi.SignedJob{Payload: base64.StdEncoding.EncodeToString(b), KeyID: p.KeyID,
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(s.key, append([]byte(evalDomain), b...)))}, nil
}

// VerifyEval checks an eval job's signature against the pinned keys, its validity window, the suite hash, and that
// every signed field matches the job the runner is about to run.
func (p Pinned) VerifyEval(j *runnerapi.EvalJob, clusterID string, now time.Time) (*EvalPayload, error) {
	if j.Signed == nil {
		return nil, errors.New("eval job is not signed")
	}
	pub, ok := p[j.Signed.KeyID]
	if !ok {
		return nil, fmt.Errorf("eval job signed by unknown key %q", j.Signed.KeyID)
	}
	body, err1 := base64.StdEncoding.DecodeString(j.Signed.Payload)
	sig, err2 := base64.StdEncoding.DecodeString(j.Signed.Signature)
	if err1 != nil || err2 != nil || !ed25519.Verify(pub, append([]byte(evalDomain), body...), sig) {
		return nil, errors.New("eval job signature does not verify")
	}
	var pl EvalPayload
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&pl); err != nil {
		return nil, fmt.Errorf("signed payload: %w", err)
	}
	sum := sha256.Sum256([]byte(j.SuiteYAML))
	want := EvalPayloadOf(j, clusterID)
	if want.Metrics == nil {
		want.Metrics = []string{}
	}
	switch {
	case pl.KeyID != j.Signed.KeyID:
		return nil, errors.New("signed key id mismatch")
	case !ValidNonce(pl.Nonce):
		return nil, errors.New("eval job nonce missing or malformed")
	case now.Before(pl.IssuedAt.Add(-Skew)):
		return nil, errors.New("eval job issued in the future")
	case !now.Before(pl.ExpiresAt.Add(Skew)):
		return nil, fmt.Errorf("eval job expired at %s", pl.ExpiresAt.UTC().Format(time.RFC3339))
	case hex.EncodeToString(sum[:]) != j.SuiteSHA256:
		return nil, errors.New("suite does not match its hash")
	case pl.JobID != want.JobID, pl.ClusterID != want.ClusterID, pl.SuiteID != want.SuiteID, pl.SuiteSHA256 != want.SuiteSHA256,
		pl.AgentID != want.AgentID, pl.TargetSHA256 != want.TargetSHA256, pl.Mode != want.Mode, pl.Repeats != want.Repeats,
		pl.Seed != want.Seed, pl.Concurrency != want.Concurrency, !slices.Equal(pl.Metrics, want.Metrics), pl.Attempt != want.Attempt,
		pl.Nonce != want.Nonce:
		return nil, errors.New("eval job does not match its signed payload")
	}
	return &pl, nil
}
