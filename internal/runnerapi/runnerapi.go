// Package runnerapi is the versioned wire contract between holdfast-runner and the control plane (/runner/v1).
// HTTPS + JSON long-poll, outbound from the customer's cluster only.
package runnerapi

import (
	"fmt"
	"time"

	"github.com/Karthik-099/holdfast/pkg/canary"
	"github.com/Karthik-099/holdfast/pkg/canary/stores"
	"github.com/Karthik-099/holdfast/pkg/engine"
	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/integration"
)

const Path = "/runner/v1"

type EnrollRequest struct {
	EnrollToken string `json:"enroll_token"`
	PublicKey   string `json:"public_key"` // PEM; the server will only accept attestations signed by this key
	Version     string `json:"version"`
	// ClusterID is set when an enrolled runner re-enrols (after its token was revoked): a token minted for
	// another cluster is then refused instead of consumed.
	ClusterID string `json:"cluster_id,omitempty"`
}

type EnrollResponse struct {
	ClusterID   string `json:"cluster_id"`
	ClusterName string `json:"cluster_name"`
	RunnerToken string `json:"runner_token"`
	// JobKeys are the control plane's job-signing public keys; the runner pins them. RequireSignedJobs: the runner
	// refuses unsigned jobs (true for every enrolment since signed jobs exist).
	JobKeys           *KeySet `json:"job_keys,omitempty"`
	RequireSignedJobs bool    `json:"require_signed_jobs,omitempty"`
}

type LeaseRequest struct {
	Version string `json:"version"`
	// JobSigning is the highest signed-job payload version the runner verifies (2: with a replay nonce). Runners
	// that omit it get v1 jobs during the transition.
	JobSigning int `json:"job_signing,omitempty"`
}

// Job is one approved run. The runner re-hashes ScenarioYAML and refuses it if it does not match ScenarioSHA256.
type Job struct {
	RunID          string   `json:"run_id"`
	ScenarioYAML   string   `json:"scenario_yaml"`
	ScenarioSHA256 string   `json:"scenario_sha256"`
	Target         string   `json:"target"`
	EgressAllow    []string `json:"egress_allow"`
	ApprovedBy     string   `json:"approved_by"`
	Attempt        int      `json:"attempt"`
	// LeaseSeconds is how long the lease lasts; the runner heartbeats well within it so long runs keep it.
	LeaseSeconds int `json:"lease_seconds,omitempty"`
	// Live is set when the run attacks a real agent; its config carries decrypted credentials.
	Live *engine.Live `json:"live,omitempty"`
	// AgentID is the registered agent a live run attacks; covered by Signed.
	AgentID string `json:"agent_id,omitempty"`
	// Signed is the control plane's Ed25519 signature over the job (see package jobsign).
	Signed *SignedJob `json:"signed,omitempty"`
	// Nonce identifies this lease (signed in v2 jobs). The runner runs each nonce once and returns it with the
	// result or refusal; the control plane discards those of a superseded lease.
	Nonce string `json:"nonce,omitempty"`
}

// SignedJob carries the canonical job payload (base64 JSON, jobsign.Payload) and its Ed25519 signature (base64).
type SignedJob struct {
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
	KeyID     string `json:"key_id"`
}

// JobKey is one job-signing public key (raw Ed25519, base64).
type JobKey struct {
	KeyID     string `json:"key_id"`
	PublicKey string `json:"public_key"`
}

// KeySet is the control plane's current job-signing keys (at most 2, for rotation), signed by each of their
// private keys. A runner accepts a new set only when a key it already pins signed it.
type KeySet struct {
	Keys       []JobKey `json:"keys"`
	Signatures []KeySig `json:"signatures"`
}

type KeySig struct {
	KeyID     string `json:"key_id"`
	Signature string `json:"signature"`
}

// Refusal is POST /runner/v1/runs/{id}/refuse: the runner will not execute the leased run (bad signature, local policy).
type Refusal struct {
	Attempt int    `json:"attempt"`
	Reason  string `json:"reason"`
	Nonce   string `json:"nonce,omitempty"`
}

// Lease is what /lease returns: exactly one of Run or Task.
type Lease struct {
	Run  *Job    `json:"run,omitempty"`
	Task *Task   `json:"task,omitempty"`
	Keys *KeySet `json:"keys,omitempty"` // sent with runs so pinned job-signing keys can follow a rotation
}

// Task is an integration test or discovery. Config carries decrypted credentials; it only ever travels
// to the runner that owns the integration, over its authenticated channel.
type Task struct {
	ID       string             `json:"id"`
	Kind     string             `json:"kind"` // test | discover | contain | restore | canary | check_access
	Provider string             `json:"provider"`
	Config   map[string]string  `json:"config"`
	Rules    *integration.Rules `json:"rules"`
	Attempt  int                `json:"attempt"`
	Contain  *Containment       `json:"contain,omitempty"` // kind contain | restore
	Canary   *CanaryOp          `json:"canary,omitempty"`  // kind canary
	Check    *AccessCheck       `json:"check,omitempty"`   // kind check_access
}

type TaskResult struct {
	Test    *integration.TestResult `json:"test,omitempty"`
	Targets []integration.Target    `json:"targets,omitempty"`
	Error   string                  `json:"error,omitempty"`
	Contain *ContainResult          `json:"contain,omitempty"`
	Canary  *stores.Result          `json:"canary,omitempty"`
	Check   *evidence.Envelope      `json:"check,omitempty"` // kind check_access: the signed hop proof
}

// AccessCheck is the work of a check_access task: ask the cloud, read-only, whether one hop of an attack path is
// allowed. The runner answers with a hop proof (evidence.SignAccessCheck) carrying these fields back.
type AccessCheck struct {
	ID          string `json:"id"`
	Identity    string `json:"identity"`
	Action      string `json:"action"`
	Resource    string `json:"resource,omitempty"`
	Namespace   string `json:"namespace,omitempty"`
	Name        string `json:"name,omitempty"`
	TechniqueID string `json:"technique_id"`
	Edge        string `json:"edge"`
}

type ResultRequest struct {
	Outcome *engine.Outcome `json:"outcome"`
	// Canaries are the run's canary values (per-secret twin canaries as needles). The control plane keeps them,
	// sealed, for its watch window and links later sightings to the run; only those matching the signed
	// statement's commitments are kept.
	Canaries canary.Set `json:"canaries,omitempty"`
	// Nonce is the lease's job nonce; a result for any other lease of the run is discarded.
	Nonce string `json:"nonce,omitempty"`
}

// Heartbeat extends a run's lease; Attempt must match the lease the runner holds.
type Heartbeat struct {
	Attempt int `json:"attempt"`
}

// HaltWatch is POST /runner/v1/halt: the runner long-polls it with the runs and tasks it is executing and
// returns at once when any of them must stop.
type HaltWatch struct {
	Runs  []string `json:"runs"`
	Tasks []string `json:"tasks"`
}

// HaltState answers HaltWatch. Halted means the whole cluster is halted: cancel everything in flight.
type HaltState struct {
	Halted      bool     `json:"halted,omitempty"`
	HaltID      string   `json:"halt_id,omitempty"`
	Level       int      `json:"level,omitempty"`
	Reason      string   `json:"reason,omitempty"`
	CancelRuns  []string `json:"cancel_runs,omitempty"`
	CancelTasks []string `json:"cancel_tasks,omitempty"`
	Drill       string   `json:"drill,omitempty"` // a drill halt to acknowledge; nothing is cancelled
}

// HaltAck acknowledges a halt or drill. Payload is canonical JSON (HaltAckPayload) and Signature the runner
// key's ASN.1 ECDSA signature over its SHA-256, base64.
type HaltAck struct {
	HaltID    string `json:"halt_id"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

type HaltAckPayload struct {
	HaltID         string `json:"halt_id"`
	ClusterID      string `json:"cluster_id"`
	ReceivedAt     string `json:"received_at"`
	CancelledRuns  int    `json:"cancelled_runs"`
	CancelledTasks int    `json:"cancelled_tasks"`
	Drill          bool   `json:"drill"`
}

// Containment is the work of a contain or restore task.
type Containment struct {
	ID       string             `json:"id"`
	Action   string             `json:"action"` // scale_to_zero | deny_all_netpol | disable_keys | revoke_sessions | rotate_sa_token
	Target   integration.Target `json:"target"`
	Params   map[string]string  `json:"params,omitempty"`
	Previous map[string]any     `json:"previous,omitempty"` // restore only: what contain recorded
	DryRun   bool               `json:"dry_run,omitempty"`  // a drill: check permissions, change nothing
}

// ContainResult is signed like HaltAck: Payload is JSON {containment_id, kind, action, target, previous, dry_run, at}.
type ContainResult struct {
	Previous  map[string]any `json:"previous,omitempty"`
	Payload   string         `json:"payload"`
	Signature string         `json:"signature"`
}

// CanaryOp asks the runner to write, rotate, remove or check a live canary in a secret store it can reach, with
// the store credentials of its own environment. The runner posts the result to /placements/{id}/result.
type CanaryOp struct {
	Op     string        `json:"op"` // plant | rotate | revoke | verify
	Store  string        `json:"store"`
	Path   string        `json:"path"`
	Secret stores.Secret `json:"secret"`
}

// ProofHeader carries proof that a lease or task-result request comes from the holder of the cluster's signing
// key: "<unix seconds>.<base64 ASN.1 ECDSA signature over SHA-256 of LeaseProof or ResultProof>". The control plane
// requires it for a runner token kept only to run a halt's credential revocations.
const ProofHeader = "X-Holdfast-Proof"

func LeaseProof(clusterID string, t time.Time) string {
	return fmt.Sprintf("lease|%s|%d", clusterID, t.Unix())
}

func ResultProof(clusterID, taskID string, t time.Time) string {
	return fmt.Sprintf("result|%s|%s|%d", clusterID, taskID, t.Unix())
}
