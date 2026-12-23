package runner

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Karthik-099/holdfast/internal/config"
	"github.com/Karthik-099/holdfast/internal/runnerapi"
	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/integration"
)

// partialContainer changes something, then fails.
type partialContainer struct{}

func (partialContainer) Spec() integration.Spec { return integration.Spec{Provider: "test-partial"} }
func (partialContainer) Test(context.Context, integration.Env) (integration.TestResult, error) {
	return integration.TestResult{}, nil
}
func (partialContainer) Discover(context.Context, integration.Env) ([]integration.Target, error) {
	return nil, nil
}
func (partialContainer) Contain(context.Context, integration.Env, integration.Containment) (map[string]any, error) {
	return map[string]any{"replicas": 2}, errors.New("scaled 1 of 2")
}
func (partialContainer) Restore(context.Context, integration.Env, integration.Containment) error {
	return nil
}

func init() { integration.Register(partialContainer{}) }

func verify(t *testing.T, key *ecdsa.PrivateKey, msg, sig string) bool {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(sig)
	h := sha256.Sum256([]byte(msg))
	return err == nil && ecdsa.VerifyASN1(&key.PublicKey, h[:], raw)
}

// Lease and task-result requests carry a proof of the runner key, bound to the cluster and the task.
func TestProofHeader(t *testing.T) {
	key, err := evidence.LoadOrCreateKey(filepath.Join(t.TempDir(), "signing.key"))
	if err != nil {
		t.Fatal(err)
	}
	r := &Runner{key: key, creds: creds{ClusterID: "cluster-1"}}
	parse := func(h string) (time.Time, string) {
		ts, sig, _ := strings.Cut(h, ".")
		sec, _ := strconv.ParseInt(ts, 10, 64)
		return time.Unix(sec, 0), sig
	}
	at, sig := parse(r.proof("/lease"))
	if time.Since(at) > 5*time.Second || !verify(t, key, runnerapi.LeaseProof("cluster-1", at), sig) {
		t.Fatal("lease proof does not verify")
	}
	at, sig = parse(r.proof("/tasks/t9/result"))
	if !verify(t, key, runnerapi.ResultProof("cluster-1", "t9", at), sig) || verify(t, key, runnerapi.ResultProof("cluster-1", "t8", at), sig) {
		t.Fatal("result proof is not bound to its task")
	}
	if r.proof("/halt") != "" || (&Runner{}).proof("/lease") != "" {
		t.Fatal("proof sent where it is not needed or without a key")
	}
}

// A partial containment's previous state is signed: the control plane keeps only signed state.
func TestPartialContainmentIsSigned(t *testing.T) {
	key, err := evidence.LoadOrCreateKey(filepath.Join(t.TempDir(), "signing.key"))
	if err != nil {
		t.Fatal(err)
	}
	r := &Runner{cfg: config.DefaultRunner(), key: key, creds: creds{ClusterID: "cluster-1"}}
	res := r.runContain(t.Context(), &runnerapi.Task{ID: "t1", Kind: "contain", Provider: "test-partial", Contain: &runnerapi.Containment{ID: "c1", Action: "scale_to_zero"}})
	if res.Error == "" || res.Contain == nil || !verify(t, key, res.Contain.Payload, res.Contain.Signature) {
		t.Fatalf("partial result: %+v", res)
	}
	var pl map[string]any
	_ = json.Unmarshal([]byte(res.Contain.Payload), &pl)
	if pl["containment_id"] != "c1" || pl["failed"] != true || pl["previous"].(map[string]any)["replicas"] != float64(2) {
		t.Fatalf("payload: %v", pl)
	}
}
