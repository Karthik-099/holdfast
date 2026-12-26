package runnerapi

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/Karthik-099/holdfast/pkg/conv"
	"github.com/Karthik-099/holdfast/pkg/evidence"
)

// Eval jobs: a quality run of a simulated-caller suite (pkg/sim) against a registered agent, leased from
// POST /runner/v1/eval/lease, kept alive with /eval/{id}/heartbeat and reported to /eval/{id}/result.

// EvalTarget is the agent an eval job talks to. Config carries decrypted credentials, like Job.Live.
type EvalTarget struct {
	Name        string            `json:"name"`
	Adapter     string            `json:"adapter"`
	Config      map[string]string `json:"config"`
	Environment string            `json:"environment,omitempty"`
}

// EvalJob is one leased eval run. The runner re-hashes SuiteYAML; jobsign.VerifyEval checks it and every signed field.
type EvalJob struct {
	ID           string      `json:"id"`
	Org          string      `json:"org"`
	SuiteID      string      `json:"suite_id"`
	SuiteYAML    string      `json:"suite_yaml"`
	SuiteSHA256  string      `json:"suite_sha256"`
	AgentID      string      `json:"agent_id"`
	Target       *EvalTarget `json:"target"`
	Mode         string      `json:"mode"` // text | audio
	Repeats      int         `json:"repeats"`
	Seed         int64       `json:"seed"`
	Concurrency  int         `json:"concurrency"`
	Metrics      []string    `json:"metrics,omitempty"` // extra pkg/evals specs on top of each scenario's own
	Attempt      int         `json:"attempt"`
	LeaseSeconds int         `json:"lease_seconds"`
	Nonce        string      `json:"nonce"`
	Signed       *SignedJob  `json:"signed"`
}

// EvalLease is what /eval/lease returns with 200 (204: nothing to do).
type EvalLease struct {
	Job  *EvalJob `json:"job"`
	Keys *KeySet  `json:"keys,omitempty"`
}

// EvalResult is the body the runner signs. Audio maps a conversation id to its stereo WAV (left caller, right
// agent), base64, at most MaxEvalAudio bytes decoded.
type EvalResult struct {
	Summary       conv.RunSummary     `json:"summary"`
	Conversations []conv.Conversation `json:"conversations"`
	Audio         map[string]string   `json:"audio,omitempty"`
}

// MaxEvalAudio caps one stored recording.
const MaxEvalAudio = 8 << 20

// EvalResultRequest is POST /runner/v1/eval/{id}/result. Result is the exact JSON bytes of an EvalResult; Envelope
// is a DSSE in-toto statement signed by the runner key whose subject digest is the SHA-256 of those bytes.
type EvalResultRequest struct {
	Result   json.RawMessage    `json:"result"`
	Envelope *evidence.Envelope `json:"envelope"`
	Nonce    string             `json:"nonce"`
}

// EvalHeartbeat extends an eval lease; Attempt must match the lease the runner holds.
type EvalHeartbeat struct {
	Attempt int `json:"attempt"`
}

// EvalPredicateType is the signed statement of an eval result.
const EvalPredicateType = "https://holdfast.dev/attestation/eval-run/v1"

// EvalPredicate ties a result to its job lease.
type EvalPredicate struct {
	JobID       string    `json:"job_id"`
	ClusterID   string    `json:"cluster_id"`
	Nonce       string    `json:"nonce"`
	SuiteSHA256 string    `json:"suite_sha256"`
	Finished    time.Time `json:"finished"`
}

type evalStatement struct {
	Type          string             `json:"_type"`
	Subject       []evidence.Subject `json:"subject"`
	PredicateType string             `json:"predicateType"`
	Predicate     EvalPredicate      `json:"predicate"`
}

// SignEvalResult signs result (the exact bytes sent as EvalResultRequest.Result) for a job lease.
func SignEvalResult(p EvalPredicate, result []byte, key crypto.Signer) (*evidence.Envelope, error) {
	h := sha256.Sum256(result)
	body, err := json.Marshal(evalStatement{evidence.StatementType, []evidence.Subject{{Name: "eval/" + p.JobID,
		Digest: map[string]string{"sha256": hex.EncodeToString(h[:])}}}, EvalPredicateType, p})
	if err != nil {
		return nil, err
	}
	return evidence.SignPayload(evidence.PayloadType, body, key)
}

// VerifyEvalResult checks env against the cluster key and that it covers exactly result; it returns the predicate
// for the caller to match against the lease. Any other statement type is refused.
func VerifyEvalResult(env *evidence.Envelope, pub *ecdsa.PublicKey, result []byte) (*EvalPredicate, error) {
	body, err := evidence.VerifyPayload(env, evidence.PayloadType, pub)
	if err != nil {
		return nil, err
	}
	var st evalStatement
	if err := json.Unmarshal(body, &st); err != nil {
		return nil, err
	}
	h := sha256.Sum256(result)
	switch {
	case st.Type != evidence.StatementType || st.PredicateType != EvalPredicateType:
		return nil, errors.New("statement is not a Holdfast eval result")
	case len(st.Subject) != 1 || st.Subject[0].Name != "eval/"+st.Predicate.JobID || st.Subject[0].Digest["sha256"] != hex.EncodeToString(h[:]):
		return nil, errors.New("signature does not cover this result")
	}
	return &st.Predicate, nil
}
