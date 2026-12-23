package runner

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Karthik-099/holdfast/internal/config"
	"github.com/Karthik-099/holdfast/internal/runnerapi"
	"github.com/Karthik-099/holdfast/pkg/driver"
	"github.com/Karthik-099/holdfast/pkg/engine"
	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

// blocking is an attack that runs until it is cancelled.
type blocking struct {
	started   chan struct{}
	cancelled chan time.Time
}

func (b *blocking) Attack(ctx context.Context, _ *scenario.Scenario, _ driver.Env) (driver.Result, error) {
	close(b.started)
	<-ctx.Done()
	b.cancelled <- time.Now()
	return driver.Result{}, ctx.Err()
}

type fakeCP struct {
	halt   chan struct{} // closed: the cluster is halted
	leases atomic.Int32
	mu     sync.Mutex
	acks   []runnerapi.HaltAck
	job    *runnerapi.Job
}

func (f *fakeCP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	switch r.URL.Path {
	case "/runner/v1/lease":
		if f.leases.Add(1) == 1 {
			_ = json.NewEncoder(w).Encode(runnerapi.Lease{Run: f.job})
			return
		}
		time.Sleep(50 * time.Millisecond)
		w.WriteHeader(http.StatusNoContent)
	case "/runner/v1/halt":
		select {
		case <-f.halt:
			_ = json.NewEncoder(w).Encode(runnerapi.HaltState{Halted: true, HaltID: "halt-1", Level: 1, Reason: "test"})
		case <-time.After(2 * time.Second):
			_, _ = w.Write([]byte(`{}`))
		case <-r.Context().Done():
		}
	case "/runner/v1/halt/ack":
		var a runnerapi.HaltAck
		_ = json.Unmarshal(body, &a)
		f.mu.Lock()
		f.acks = append(f.acks, a)
		f.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	default: // heartbeats, results
		w.WriteHeader(http.StatusNoContent)
	}
}

func testRunner(t *testing.T) (*Runner, *fakeCP, *blocking) {
	t.Helper()
	raw, err := os.ReadFile("../../scenarios/HF-2026-0001.yaml")
	if err != nil {
		t.Fatal(err)
	}
	sc, err := scenario.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	cp := &fakeCP{halt: make(chan struct{}), job: &runnerapi.Job{RunID: "ar-halt-test", ScenarioYAML: string(raw), ScenarioSHA256: sc.SHA256,
		Target: "sim/agent", Attempt: 1, LeaseSeconds: 300}}
	ts := httptest.NewServer(cp)
	t.Cleanup(ts.Close)
	dir := t.TempDir()
	key, err := evidence.LoadOrCreateKey(filepath.Join(dir, "signing.key"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultRunner()
	cfg.Server, cfg.StateDir, cfg.Workers = ts.URL, dir, 1
	b := &blocking{started: make(chan struct{}), cancelled: make(chan time.Time, 1)}
	r := &Runner{cfg: cfg, log: slog.New(slog.NewTextHandler(io.Discard, nil)), key: key, http: ts.Client(),
		creds: creds{Server: ts.URL, ClusterID: "cluster-1", ClusterName: "test", RunnerToken: "hfr_test"}}
	r.engine = &engine.Engine{Driver: b, Key: key, Cluster: "test", SinkAddr: "127.0.0.1:0"}
	return r, cp, b
}

func waitStart(t *testing.T, b *blocking) {
	t.Helper()
	select {
	case <-b.started:
	case <-time.After(10 * time.Second):
		t.Fatal("attack never started")
	}
}

func waitCancel(t *testing.T, b *blocking, from time.Time, within time.Duration) time.Duration {
	t.Helper()
	select {
	case at := <-b.cancelled:
		if d := at.Sub(from); d > within {
			t.Fatalf("attack cancelled after %v, want < %v", d, within)
		} else {
			return d
		}
	case <-time.After(within):
		t.Fatalf("attack not cancelled within %v", within)
	}
	return 0
}

// A halt from the control plane cancels the attack in flight well under 5 s, and the runner acknowledges with a
// statement signed by its key.
func TestHaltCancelsRunFast(t *testing.T) {
	r, cp, b := testRunner(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Run(ctx)
	waitStart(t, b)
	t0 := time.Now()
	close(cp.halt)
	d := waitCancel(t, b, t0, 5*time.Second)
	t.Logf("halt to cancellation: %v", d)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		cp.mu.Lock()
		n := len(cp.acks)
		cp.mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	cp.mu.Lock()
	defer cp.mu.Unlock()
	if len(cp.acks) == 0 {
		t.Fatal("no halt acknowledgement")
	}
	a := cp.acks[0]
	sig, _ := base64.StdEncoding.DecodeString(a.Signature)
	h := sha256.Sum256([]byte(a.Payload))
	var pl runnerapi.HaltAckPayload
	_ = json.Unmarshal([]byte(a.Payload), &pl)
	if !ecdsa.VerifyASN1(r.pub(), h[:], sig) || pl.HaltID != "halt-1" || pl.CancelledRuns != 1 || pl.ClusterID != "cluster-1" {
		t.Fatalf("ack: %+v %+v", a, pl)
	}
}

// The cluster owner's local HALT file cancels the run without the control plane and stops leasing.
func TestLocalHaltFile(t *testing.T) {
	r, cp, b := testRunner(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Run(ctx)
	waitStart(t, b)
	t0 := time.Now()
	if err := os.WriteFile(filepath.Join(r.cfg.StateDir, LocalHaltFile), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	waitCancel(t, b, t0, 3*time.Second)
	time.Sleep(300 * time.Millisecond)
	n := cp.leases.Load()
	time.Sleep(1500 * time.Millisecond)
	if cp.leases.Load() != n {
		t.Fatal("runner kept leasing while locally halted")
	}
	if err := os.Remove(filepath.Join(r.cfg.StateDir, LocalHaltFile)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2500 * time.Millisecond)
	if cp.leases.Load() == n {
		t.Fatal("runner did not lease again after the HALT file was removed")
	}
}

// A control-plane halt (or a revoked token) stops runs and tasks but not a containment in flight: a credential
// revocation queued by the halt must finish.
func TestStopWorkSparesContainment(t *testing.T) {
	var f inflight
	cancelled := map[string]bool{}
	for _, k := range []string{"run:r1", "task:t1", "contain:c1"} {
		f.track(k, func() { cancelled[k] = true })
	}
	if runs, tasks := f.stopWork(); runs != 1 || tasks != 1 || cancelled["contain:c1"] || !cancelled["run:r1"] || !cancelled["task:t1"] {
		t.Fatalf("stopWork: %d %d %v", runs, tasks, cancelled)
	}
	f.stop(nil) // the local kill switch stops everything
	if !cancelled["contain:c1"] {
		t.Fatal("local stop spared the containment")
	}
}
