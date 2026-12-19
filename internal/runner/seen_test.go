package runner

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Karthik-099/holdfast/internal/jobsign"
	"github.com/Karthik-099/holdfast/internal/runnerapi"
)

// A captured signed job replayed to the runner is refused; the replay store survives restarts, forgets expired
// nonces, and refuses jobs when it cannot be written.
func TestAdmitReplay(t *testing.T) {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	s := jobsign.NewSigner(k)
	pinned, _ := jobsign.PinnedFrom(&s.Keys)
	now := time.Now()
	job := func(nonce string) *runnerapi.Job {
		j := liveJob()
		j.Nonce = nonce
		j.Signed = s.Sign(&jobsign.Payload{RunID: j.RunID, ClusterID: "c1", ScenarioID: scn.ID, ScenarioSHA256: j.ScenarioSHA256, Target: j.Target,
			LiveSHA256: jobsign.LiveDigest(j.Live), Approvers: []string{"amy@acme.test"}, RequiredApprovals: 1, Attempt: 1, IssuedAt: now,
			ExpiresAt: now.Add(time.Minute), Nonce: nonce})
		return j
	}
	r := admitRunner(t, "auto", true, pinned, "")
	captured := job(jobsign.NewNonce())
	if why := r.admit(captured, scn, now); why != "" {
		t.Fatalf("first delivery refused: %s", why)
	}
	if why := r.admit(captured, scn, now.Add(time.Second)); why != "replayed job" {
		t.Fatalf("replay: %q", why)
	}
	if why := r.admit(job(jobsign.NewNonce()), scn, now); why != "" {
		t.Fatalf("same run, new nonce: %s", why)
	}
	// a restarted runner (same state dir) still remembers
	restarted := admitRunner(t, "auto", true, pinned, "")
	restarted.cfg.StateDir = r.cfg.StateDir
	if why := restarted.admit(captured, scn, now.Add(2*time.Second)); why != "replayed job" {
		t.Fatalf("replay after restart: %q", why)
	}
	// once a nonce's job has expired (plus skew) it is pruned; the job itself no longer verifies by then anyway
	if err := markSeen(r.cfg.StateDir, "later", now.Add(time.Hour), now.Add(10*time.Minute)); err != nil {
		t.Fatal(err)
	}
	var seen map[string]int64
	b, _ := os.ReadFile(filepath.Join(r.cfg.StateDir, seenFile))
	if err := json.Unmarshal(b, &seen); err != nil || len(seen) != 1 || seen["later"] == 0 {
		t.Fatalf("pruned store: %v %v", seen, err)
	}
	// a full store refuses rather than forgets
	defer func(n int) { maxSeen = n }(maxSeen)
	maxSeen = 1
	if err := markSeen(r.cfg.StateDir, "another", now.Add(time.Hour), now.Add(10*time.Minute)); err == nil || errors.Is(err, errReplayed) {
		t.Fatalf("full store: %v", err)
	}
	maxSeen = 10000
	// an unwritable state dir fails closed
	ro := admitRunner(t, "auto", true, pinned, "")
	if err := os.Chmod(ro.cfg.StateDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(ro.cfg.StateDir, 0o700) })
	if os.Geteuid() != 0 { // root ignores directory permissions
		if why := ro.admit(job(jobsign.NewNonce()), scn, now); !strings.Contains(why, "replay") {
			t.Fatalf("unwritable store: %q", why)
		}
	}
	// a corrupt store also fails closed
	bad := admitRunner(t, "auto", true, pinned, "")
	if err := os.WriteFile(filepath.Join(bad.cfg.StateDir, seenFile), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if why := bad.admit(job(jobsign.NewNonce()), scn, now); !strings.Contains(why, "corrupt") {
		t.Fatalf("corrupt store: %q", why)
	}
}

// Transition: a v1 job (older control plane, no nonce) runs only while require_signed_jobs is false.
func TestAdmitV1Transition(t *testing.T) {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	s := jobsign.NewSigner(k)
	pinned, _ := jobsign.PinnedFrom(&s.Keys)
	now := time.Now()
	j := liveJob()
	j.Signed = s.Sign(&jobsign.Payload{RunID: j.RunID, ClusterID: "c1", ScenarioID: scn.ID, ScenarioSHA256: j.ScenarioSHA256, Target: j.Target,
		LiveSHA256: jobsign.LiveDigest(j.Live), Approvers: []string{"amy@acme.test"}, RequiredApprovals: 1, Attempt: 1, IssuedAt: now, ExpiresAt: now.Add(time.Minute)})
	for _, c := range []struct {
		require  string
		enrolled bool
		ok       bool
	}{{"auto", true, false}, {"true", false, false}, {"auto", false, false}, {"false", true, true}} {
		why := admitRunner(t, c.require, c.enrolled, pinned, "").admit(j, scn, now)
		if (why == "") != c.ok {
			t.Errorf("require %s enrolled-signed %v: %q", c.require, c.enrolled, why)
		}
	}
}
