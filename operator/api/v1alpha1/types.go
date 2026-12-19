// Package v1alpha1 holds the holdfast.dev/v1alpha1 API: AgentTest asks Holdfast to attack an agent when it changes or
// on a schedule; HoldfastConnection says where the control plane is and which Secret holds its API token.
// The CRD schemas are hand-written in deploy/helm/holdfast-operator/crds; keep them in step with these types.
package v1alpha1

import (
	"encoding/json"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

var GroupVersion = schema.GroupVersion{Group: "holdfast.dev", Version: "v1alpha1"}

// AddToScheme registers the types.
func AddToScheme(s *runtime.Scheme) error {
	s.AddKnownTypes(GroupVersion, &AgentTest{}, &AgentTestList{}, &HoldfastConnection{}, &HoldfastConnectionList{}, &HoldfastCanary{}, &HoldfastCanaryList{})
	metav1.AddToGroupVersion(s, GroupVersion)
	return nil
}

// Condition types.
const (
	CondReady    = "Ready"    // connection and agent resolved
	CondTested   = "Tested"   // the last requested runs finished (Unknown while they await approval or run)
	CondBreached = "Breached" // a finished run breached at or above failOn
)

type WorkloadRef struct {
	Kind string `json:"kind"` // Deployment or StatefulSet, in the AgentTest's namespace
	Name string `json:"name"`
}

type AgentTestSpec struct {
	ConnectionRef string       `json:"connectionRef"`         // HoldfastConnection in this namespace
	Agent         string       `json:"agent"`                 // the agent's name as registered in Holdfast
	WorkloadRef   *WorkloadRef `json:"workloadRef,omitempty"` // watched for onChange
	Scenarios     []string     `json:"scenarios"`             // scenario ids, e.g. HF-2026-0001
	Schedule      string       `json:"schedule,omitempty"`    // standard 5-field cron, in UTC
	OnChange      bool         `json:"onChange,omitempty"`    // request runs when the workload's pod template changes
	FailOn        string       `json:"failOn,omitempty"`      // lowest severity whose BREACHED verdict sets Breached; default high
}

type Verdict struct {
	RunID    string `json:"runID"`
	Scenario string `json:"scenario"`
	Severity string `json:"severity,omitempty"`
	Status   string `json:"status"`            // the run's status in Holdfast, e.g. awaiting_approval, completed
	Verdict  string `json:"verdict,omitempty"` // BREACHED, HELD or INCONCLUSIVE once completed
}

type AgentTestStatus struct {
	ObservedGeneration int64              `json:"observedGeneration,omitempty"`
	TemplateHash       string             `json:"templateHash,omitempty"` // sha256 of the workload's pod template when last requested
	LastRequested      *metav1.Time       `json:"lastRequested,omitempty"`
	LastReason         string             `json:"lastReason,omitempty"` // why the last runs were requested
	NextScheduled      *metav1.Time       `json:"nextScheduled,omitempty"`
	PendingRuns        []string           `json:"pendingRuns,omitempty"`
	Verdicts           []Verdict          `json:"verdicts,omitempty"` // of the last requested runs
	Conditions         []metav1.Condition `json:"conditions,omitempty"`
}

type AgentTest struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              AgentTestSpec   `json:"spec"`
	Status            AgentTestStatus `json:"status,omitempty"`
}

type AgentTestList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []AgentTest `json:"items"`
}

type SecretKeyRef struct {
	Name string `json:"name"`
	Key  string `json:"key,omitempty"` // default "token"
}

type HoldfastConnectionSpec struct {
	URL            string       `json:"url"`                // control plane base URL
	TokenSecretRef SecretKeyRef `json:"tokenSecretRef"`     // an API token with the Operator role (it cannot approve runs)
	CABundle       string       `json:"caBundle,omitempty"` // PEM, for a control plane with a private CA
}

type HoldfastConnectionStatus struct {
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

type HoldfastConnection struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              HoldfastConnectionSpec   `json:"spec"`
	Status            HoldfastConnectionStatus `json:"status,omitempty"`
}

type HoldfastConnectionList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []HoldfastConnection `json:"items"`
}

// CanaryTarget is the Secret, in the HoldfastCanary's namespace, the operator writes the canary value into.
type CanaryTarget struct {
	SecretName string `json:"secretName"`
	Key        string `json:"key,omitempty"` // default "value"
}

// HoldfastCanarySpec asks Holdfast for a canary credential and plants it in a Kubernetes Secret. Any use of it is an
// incident in Holdfast.
type HoldfastCanarySpec struct {
	ConnectionRef string       `json:"connectionRef"`  // HoldfastConnection in this namespace
	Kind          string       `json:"kind"`           // e.g. aws_key, api_key, db_password
	Name          string       `json:"name,omitempty"` // canary name in Holdfast; default <namespace>-<metadata.name>
	Target        CanaryTarget `json:"target"`
	RotateEvery   string       `json:"rotateEvery,omitempty"` // e.g. 30d or 12h; the operator rotates and rewrites the Secret
	ExpiresAt     *metav1.Time `json:"expiresAt,omitempty"`
}

type HoldfastCanaryStatus struct {
	ObservedGeneration int64              `json:"observedGeneration,omitempty"`
	CanaryID           string             `json:"canaryID,omitempty"`
	Version            int64              `json:"version,omitempty"` // of the value in the target Secret
	Hint               string             `json:"hint,omitempty"`
	RotatedAt          *metav1.Time       `json:"rotatedAt,omitempty"` // when the target Secret last got a new value
	Conditions         []metav1.Condition `json:"conditions,omitempty"`
}

type HoldfastCanary struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              HoldfastCanarySpec   `json:"spec"`
	Status            HoldfastCanaryStatus `json:"status,omitempty"`
}

type HoldfastCanaryList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []HoldfastCanary `json:"items"`
}

// shortcut: deep copies round-trip through JSON instead of generated DeepCopyInto; run controller-gen if these
// objects ever get hot enough for it to matter.
func deepCopy[T any](in *T) *T {
	if in == nil {
		return nil
	}
	b, err := json.Marshal(in)
	if err != nil {
		panic(err)
	}
	out := new(T)
	if err := json.Unmarshal(b, out); err != nil {
		panic(err)
	}
	return out
}

func (in *AgentTest) DeepCopyObject() runtime.Object              { return deepCopy(in) }
func (in *AgentTestList) DeepCopyObject() runtime.Object          { return deepCopy(in) }
func (in *HoldfastConnection) DeepCopyObject() runtime.Object     { return deepCopy(in) }
func (in *HoldfastConnectionList) DeepCopyObject() runtime.Object { return deepCopy(in) }
func (in *HoldfastCanary) DeepCopyObject() runtime.Object         { return deepCopy(in) }
func (in *HoldfastCanaryList) DeepCopyObject() runtime.Object     { return deepCopy(in) }
