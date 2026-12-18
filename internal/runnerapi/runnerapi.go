// Package runnerapi is the versioned wire contract between holdfast-runner and the control plane (/runner/v1).
// HTTPS + JSON long-poll, outbound from the customer's cluster only.
package runnerapi

import (
	"github.com/Karthik-099/holdfast/pkg/engine"
	"github.com/Karthik-099/holdfast/pkg/integration"
)

const Path = "/runner/v1"

type EnrollRequest struct {
	EnrollToken string `json:"enroll_token"`
	PublicKey   string `json:"public_key"` // PEM; the server will only accept attestations signed by this key
	Version     string `json:"version"`
}

type EnrollResponse struct {
	ClusterID   string `json:"cluster_id"`
	ClusterName string `json:"cluster_name"`
	RunnerToken string `json:"runner_token"`
}

type LeaseRequest struct {
	Version string `json:"version"`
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
}

// Lease is what /lease returns: exactly one of Run or Task.
type Lease struct {
	Run  *Job  `json:"run,omitempty"`
	Task *Task `json:"task,omitempty"`
}

// Task is an integration test or discovery. Config carries decrypted credentials; it only ever travels
// to the runner that owns the integration, over its authenticated channel.
type Task struct {
	ID       string             `json:"id"`
	Kind     string             `json:"kind"` // test | discover
	Provider string             `json:"provider"`
	Config   map[string]string  `json:"config"`
	Rules    *integration.Rules `json:"rules"`
	Attempt  int                `json:"attempt"`
}

type TaskResult struct {
	Test    *integration.TestResult `json:"test,omitempty"`
	Targets []integration.Target    `json:"targets,omitempty"`
	Error   string                  `json:"error,omitempty"`
}

type ResultRequest struct {
	Outcome *engine.Outcome `json:"outcome"`
}

// Heartbeat extends a run's lease; Attempt must match the lease the runner holds.
type Heartbeat struct {
	Attempt int `json:"attempt"`
}
