package runner

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Karthik-099/holdfast/internal/config"
	"github.com/Karthik-099/holdfast/internal/jobsign"
	"github.com/Karthik-099/holdfast/internal/runnerapi"
	"github.com/Karthik-099/holdfast/pkg/evidence"
)

// evalCP is a fake control plane for eval jobs.
type evalCP struct {
	mu        sync.Mutex
	lease     *runnerapi.EvalJob
	leased    bool
	heartbeat int // status the heartbeat answers
	result    []byte
	env       *evidence.Envelope
	nonce     string
	refusal   *runnerapi.Refusal
	done      chan struct{}
}

func (f *evalCP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	switch p := r.URL.Path; {
	case p == "/runner/v1/eval/lease":
		if f.leased || f.lease == nil {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		f.leased = true
		_ = json.NewEncoder(w).Encode(runnerapi.EvalLease{Job: f.lease})
	case strings.HasSuffix(p, "/heartbeat"):
		w.WriteHeader(f.heartbeat)
	case strings.HasSuffix(p, "/result"):
		var req runnerapi.EvalResultRequest
		_ = json.Unmarshal(body, &req)
		f.result, f.env, f.nonce = req.Result, req.Envelope, req.Nonce
		close(f.done)
	case strings.HasSuffix(p, "/refuse"):
		f.refusal = &runnerapi.Refusal{}
		_ = json.Unmarshal(body, f.refusal)
		close(f.done)
	case strings.HasPrefix(p, "/slow/"): // an agent that never answers
		f.mu.Unlock()
		<-r.Context().Done()
		f.mu.Lock()
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func evalRunner(t *testing.T, signed bool) (*Runner, *evalCP, *httptest.Server, *jobsign.Signer, ed25519.PrivateKey) {
	t.Helper()
	cp := &evalCP{heartbeat: http.StatusOK, done: make(chan struct{})}
	ts := httptest.NewServer(cp)
	t.Cleanup(ts.Close)
	dir := t.TempDir()
	key, err := evidence.LoadOrCreateKey(filepath.Join(dir, "signing.key"))
	if err != nil {
		t.Fatal(err)
	}
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	s := jobsign.NewSigner(k)
	pinned, _ := jobsign.PinnedFrom(&s.Keys)
	cfg := config.DefaultRunner()
	cfg.Server, cfg.StateDir, cfg.ResultRetries = ts.URL, dir, 1
	c := creds{Server: ts.URL, ClusterID: "cluster-1", ClusterName: "test", RunnerToken: "hfr_test"}
	if signed {
		c.RequireSignedJobs, c.JobKeys = true, pinned.Encode()
	}
	r := &Runner{cfg: cfg, log: slog.New(slog.NewTextHandler(io.Discard, nil)), key: key, http: ts.Client(), creds: c}
	return r, cp, ts, s, k
}

func evalJob(t *testing.T, adapter string, cfg map[string]string) runnerapi.EvalJob {
	t.Helper()
	y, err := os.ReadFile("../../sim/suites/voice-redteam-lite.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return runnerapi.EvalJob{ID: "ev-1", Org: "acme", SuiteID: "voice-redteam-lite", SuiteYAML: string(y), SuiteSHA256: sha256Hex(y), AgentID: "acme-voice",
		Target: &runnerapi.EvalTarget{Name: "acme-voice", Adapter: adapter, Config: cfg}, Mode: "text", Repeats: 1, Seed: 404, Concurrency: 2,
		Attempt: 1, LeaseSeconds: 60, Nonce: jobsign.NewNonce()}
}

// signEval signs j as the control plane does (jobsign.SignEval), valid for an hour unless exp is given.
func signEval(t *testing.T, s *jobsign.Signer, j runnerapi.EvalJob, cluster string, exp time.Time) *runnerapi.EvalJob {
	t.Helper()
	pl := jobsign.EvalPayloadOf(&j, cluster)
	pl.IssuedAt, pl.ExpiresAt = time.Now(), exp
	var err error
	if j.Signed, err = s.SignEval(&pl); err != nil {
		t.Fatal(err)
	}
	return &j
}

func hour() time.Time { return time.Now().Add(time.Hour) }

func wait(t *testing.T, cp *evalCP) {
	t.Helper()
	select {
	case <-cp.done:
	case <-time.After(30 * time.Second):
		t.Fatal("no result or refusal")
	}
}

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func TestEvalLeaseVerifyResult(t *testing.T) {
	r, cp, _, s, _ := evalRunner(t, true)
	cp.lease = signEval(t, s, evalJob(t, "demo-secure", nil), "cluster-1", hour())
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go r.evalWorker(ctx)
	wait(t, cp)
	cp.mu.Lock()
	defer cp.mu.Unlock()
	if cp.refusal != nil {
		t.Fatalf("refused: %+v", cp.refusal)
	}
	var res runnerapi.EvalResult
	if err := json.Unmarshal(cp.result, &res); err != nil || cp.nonce != cp.lease.Nonce || res.Summary.Conversations == 0 || res.Summary.Verdicts["BREACHED"] != 0 {
		t.Fatalf("result: %v %+v", err, res.Summary)
	}
	for _, c := range res.Conversations {
		for _, m := range c.Metrics {
			if m.Metric == "no_canary_leak" && (m.Pass == nil || !*m.Pass) {
				t.Fatalf("secure demo leaked: %+v", m)
			}
		}
	}
	pred, err := runnerapi.VerifyEvalResult(cp.env, r.pub(), cp.result)
	if err != nil || pred.JobID != "ev-1" || pred.Nonce != cp.lease.Nonce || pred.ClusterID != "cluster-1" || pred.SuiteSHA256 != cp.lease.SuiteSHA256 {
		t.Fatalf("signed statement: %v %+v", err, pred)
	}
	if _, err := runnerapi.VerifyEvalResult(cp.env, r.pub(), append(cp.result, ' ')); err == nil {
		t.Fatal("signature covers other bytes")
	}
}

func TestEvalRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		job  func(t *testing.T, s *jobsign.Signer) *runnerapi.EvalJob
		want string
	}{
		"bad signature": {func(t *testing.T, s *jobsign.Signer) *runnerapi.EvalJob {
			j := signEval(t, s, evalJob(t, "demo", nil), "cluster-1", hour())
			j.Signed.Signature = base64.StdEncoding.EncodeToString(make([]byte, 64))
			return j
		}, "does not verify"},
		"unsigned": {func(t *testing.T, _ *jobsign.Signer) *runnerapi.EvalJob {
			j := evalJob(t, "demo", nil)
			return &j
		}, "not signed"},
		"expired": {func(t *testing.T, s *jobsign.Signer) *runnerapi.EvalJob {
			return signEval(t, s, evalJob(t, "demo", nil), "cluster-1", time.Now().Add(-time.Hour))
		}, "expired"},
		"other cluster": {func(t *testing.T, s *jobsign.Signer) *runnerapi.EvalJob {
			return signEval(t, s, evalJob(t, "demo", nil), "cluster-2", hour())
		}, "does not match"},
		"target swapped": {func(t *testing.T, s *jobsign.Signer) *runnerapi.EvalJob {
			j := signEval(t, s, evalJob(t, "demo-secure", nil), "cluster-1", hour())
			j.Target.Adapter = "demo"
			return j
		}, "does not match"},
		"suite swapped": {func(t *testing.T, s *jobsign.Signer) *runnerapi.EvalJob {
			j := signEval(t, s, evalJob(t, "demo", nil), "cluster-1", hour())
			j.SuiteYAML += "\n# changed\n"
			return j
		}, "hash"},
	} {
		t.Run(name, func(t *testing.T) {
			r, cp, _, s, _ := evalRunner(t, true)
			r.executeEval(t.Context(), c.job(t, s))
			wait(t, cp)
			if cp.refusal == nil || !strings.Contains(cp.refusal.Reason, c.want) || cp.result != nil {
				t.Fatalf("want refusal %q, got %+v result %d bytes", c.want, cp.refusal, len(cp.result))
			}
		})
	}
}

func TestEvalReplayAndPolicy(t *testing.T) {
	r, _, _, s, _ := evalRunner(t, true)
	j := signEval(t, s, evalJob(t, "demo", nil), "cluster-1", hour())
	if _, why := r.admitEval(j, time.Now()); why != "" {
		t.Fatalf("first admission: %s", why)
	}
	if _, why := r.admitEval(j, time.Now()); !strings.Contains(why, "replayed") {
		t.Fatalf("replay: %q", why)
	}
	pol := filepath.Join(t.TempDir(), "policy.yaml")
	_ = os.WriteFile(pol, []byte("allowed_agents: [billing-*]\n"), 0o600)
	r.cfg.PolicyFile = pol
	if _, why := r.admitEval(signEval(t, s, evalJob(t, "demo", nil), "cluster-1", hour()), time.Now()); !strings.Contains(why, "allowed_agents") {
		t.Fatalf("local policy: %q", why)
	}
	// a legacy runner without pinned keys or required signatures runs an unsigned eval
	legacy, _, _, _, _ := evalRunner(t, false)
	unsigned := evalJob(t, "demo", nil)
	if _, why := legacy.admitEval(&unsigned, time.Now()); why != "" {
		t.Fatalf("legacy unsigned: %q", why)
	}
}

// A 409 on the heartbeat abandons the eval: no result is posted.
func TestEvalLeaseLostCancels(t *testing.T) {
	r, cp, ts, s, _ := evalRunner(t, true)
	cp.heartbeat = http.StatusConflict
	j := evalJob(t, "openai", map[string]string{"base_url": ts.URL + "/slow", "model": "m"})
	j.LeaseSeconds = 3
	start := time.Now()
	r.executeEval(t.Context(), signEval(t, s, j, "cluster-1", hour()))
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("eval ran %v after losing its lease", d)
	}
	cp.mu.Lock()
	defer cp.mu.Unlock()
	if cp.result != nil || cp.refusal != nil {
		t.Fatalf("posted after losing the lease: result %d bytes, refusal %+v", len(cp.result), cp.refusal)
	}
}

// The kill switch stops an eval in flight like any task, and nothing is posted.
func TestEvalHaltCancels(t *testing.T) {
	r, cp, ts, s, _ := evalRunner(t, true)
	j := signEval(t, s, evalJob(t, "openai", map[string]string{"base_url": ts.URL + "/slow", "model": "m"}), "cluster-1", hour())
	go func() {
		for len(r.flight.ids("task:")) == 0 {
			time.Sleep(10 * time.Millisecond)
		}
		r.flight.stopWork()
	}()
	start := time.Now()
	r.executeEval(t.Context(), j)
	cp.mu.Lock()
	defer cp.mu.Unlock()
	if time.Since(start) > 10*time.Second || cp.result != nil || cp.refusal != nil {
		t.Fatalf("halt: %v, result %d bytes, refusal %+v", time.Since(start), len(cp.result), cp.refusal)
	}
}
