// Package runner is the data-plane agent: it dials out to the control plane, leases approved runs,
// executes them with the engine and returns signed results. It needs no inbound network access.
package runner

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Karthik-099/holdfast/internal/config"
	"github.com/Karthik-099/holdfast/internal/jobsign"
	"github.com/Karthik-099/holdfast/internal/runnerapi"
	_ "github.com/Karthik-099/holdfast/pkg/agent/providers"
	"github.com/Karthik-099/holdfast/pkg/canary/stores"
	"github.com/Karthik-099/holdfast/pkg/driver"
	"github.com/Karthik-099/holdfast/pkg/engine"
	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/integration"
	_ "github.com/Karthik-099/holdfast/pkg/integration/providers"
	"github.com/Karthik-099/holdfast/pkg/kms"
	"github.com/Karthik-099/holdfast/pkg/netpolicy"
	"github.com/Karthik-099/holdfast/pkg/observe/egress"
	"github.com/Karthik-099/holdfast/pkg/observe/tetragon"
	"github.com/Karthik-099/holdfast/pkg/sandbox"
	_ "github.com/Karthik-099/holdfast/pkg/sandbox/providers"
	"github.com/Karthik-099/holdfast/pkg/scenario"
	"github.com/Karthik-099/holdfast/pkg/version"
)

type creds struct {
	Server      string `json:"server"`
	ClusterID   string `json:"cluster_id"`
	ClusterName string `json:"cluster_name"`
	RunnerToken string `json:"runner_token"`
	// JobKeys are the pinned job-signing public keys (base64 Ed25519); RequireSignedJobs came with the enrolment.
	JobKeys           []string `json:"job_keys,omitempty"`
	RequireSignedJobs bool     `json:"require_signed_jobs,omitempty"`
	// UsedEnrollTokens are SHA-256 prefixes of enrollment tokens already enrolled with or refused: one-time
	// tokens are never sent twice, so a stale HOLDFAST_ENROLL_TOKEN or token file is ignored.
	UsedEnrollTokens []string `json:"used_enroll_tokens,omitempty"`
}

type Runner struct {
	cfg    *config.Runner
	log    *slog.Logger
	creds  creds
	key    crypto.Signer // ECDSA P-256: local signing.key or a KMS key
	engine *engine.Engine
	http   *http.Client

	flight inflight  // work in flight, cancellable by the kill switch
	kube   *kubeHalt // halt ConfigMap reader; nil outside Kubernetes

	activeMu sync.Mutex
	active   map[string]bool // runs this process is executing; their twins are never reaped

	keysMu sync.Mutex // guards creds.JobKeys, creds.RunnerToken, creds.UsedEnrollTokens and credentials.json

	reenrollMu sync.Mutex // one re-enrolment at a time (reenroll.go)
	revoked    bool       // the revocation was logged; guarded by reenrollMu
}

func (r *Runner) pub() *ecdsa.PublicKey { return r.key.Public().(*ecdsa.PublicKey) }

func New(ctx context.Context, cfg *config.Runner, log *slog.Logger) (*Runner, error) {
	cfg.Server = strings.TrimRight(cfg.Server, "/")
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, err
	}
	var key crypto.Signer
	var err error
	if cfg.Signing.KMS.Enabled() {
		key, err = kms.NewSigner(ctx, cfg.Signing.KMS, nil)
	} else {
		key, err = evidence.LoadOrCreateKey(filepath.Join(cfg.StateDir, "signing.key"))
	}
	if err != nil {
		return nil, fmt.Errorf("signing key: %w", err)
	}
	client, err := httpClient(cfg)
	if err != nil {
		return nil, err
	}
	if _, err := LoadLocalPolicy(cfg.PolicyFile); err != nil { // fail at start, not on the first run
		return nil, err
	}
	key = newSwapKey(key) // re-enrolment rotates the key behind it (reenroll.go)
	r := &Runner{cfg: cfg, log: log, key: key, http: client, kube: newKubeHalt()}
	if err := r.loadOrEnroll(ctx); err != nil {
		return nil, err
	}
	r.engine = &engine.Engine{Driver: driver.Simulated{}, Key: key, Cluster: r.creds.ClusterName, SinkAddr: cfg.SinkAddr, SinkURL: cfg.SinkURL, DNSAddr: cfg.DNSAddr, DNSZone: cfg.DNSZone}
	if cfg.EgressGateway != "" {
		g := &egress.Gateway{Policy: &netpolicy.Policy{}} // default deny until a run binds it
		if err := g.Start(ctx, cfg.EgressGateway); err != nil {
			return nil, fmt.Errorf("egress_gateway: %w", err)
		}
		r.engine.Gateway = g
		log.Info("egress gateway for docker twins on", "addr", g.Addr())
	}
	if t := cfg.Tetragon; t.ExportPath != "" || t.Namespace != "" {
		// connects carry IPs; the engine maps them back to host names (observe.Names) before judging
		src := &tetragon.Source{ExportPath: t.ExportPath, Namespace: t.Namespace, HubblePath: t.HubbleExport}
		r.engine.Observer = src.Observe
		log.Info("tetragon kernel observer on", "export_path", t.ExportPath, "namespace", t.Namespace)
	}
	return r, nil
}

func (r *Runner) loadOrEnroll(ctx context.Context) error {
	p := filepath.Join(r.cfg.StateDir, "credentials.json")
	if b, err := os.ReadFile(p); err == nil {
		if err := json.Unmarshal(b, &r.creds); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		if r.creds.Server == r.cfg.Server {
			return nil
		}
		r.log.Warn("stored credentials are for a different server; enrolling again", "stored", r.creds.Server)
	}
	used := r.creds.UsedEnrollTokens // stored credentials for another server: their spent tokens are still spent
	r.creds = creds{UsedEnrollTokens: used}
	tok := r.freshEnrollToken()
	if tok == "" {
		return errors.New("not enrolled: set HOLDFAST_ENROLL_TOKEN or enroll_token_file to a new enrollment token (create one under Clusters in the UI)")
	}
	var out runnerapi.EnrollResponse
	err := r.call(ctx, "/enroll", "", runnerapi.EnrollRequest{EnrollToken: tok, PublicKey: evidence.PublicKeyPEM(r.pub()), Version: version.Version}, &out)
	if err != nil {
		return fmt.Errorf("enroll: %w", err)
	}
	r.creds = creds{Server: r.cfg.Server, ClusterID: out.ClusterID, ClusterName: out.ClusterName, RunnerToken: out.RunnerToken, RequireSignedJobs: out.RequireSignedJobs, UsedEnrollTokens: used}
	r.markUsed(tok)
	if out.JobKeys != nil {
		pinned, err := jobsign.PinnedFrom(out.JobKeys)
		if err != nil {
			return fmt.Errorf("enroll: job signing keys: %w", err)
		}
		r.creds.JobKeys = pinned.Encode()
	}
	if err := r.saveCreds(); err != nil {
		return err
	}
	r.log.Info("enrolled", "cluster", out.ClusterName, "key_id", evidence.KeyID(r.pub()))
	return nil
}

// Run starts the workers and blocks until ctx is cancelled. In-flight runs finish before it returns.
func (r *Runner) Run(ctx context.Context) {
	r.log.Info("runner started", "cluster", r.creds.ClusterName, "server", r.cfg.Server, "workers", r.cfg.Workers)
	go func() { // twins of runs a crashed runner never tore down: at start-up, then periodically for expired ones
		for {
			r.ReapTwins(ctx, false)
			select {
			case <-ctx.Done():
				return
			case <-time.After(15 * time.Minute):
			}
		}
	}()
	go r.watchHalts(ctx)
	go r.watchLocal(ctx)
	go r.evalWorker(ctx) // simulated-caller evaluations (eval.go)
	if r.cfg.Metrics.Addr != "" {
		go r.serveMetrics(ctx)
	}
	done := make(chan struct{})
	for i := 0; i < r.cfg.Workers; i++ {
		go func() { r.worker(ctx); done <- struct{}{} }()
	}
	for i := 0; i < r.cfg.Workers; i++ {
		<-done
	}
}

func (r *Runner) worker(ctx context.Context) {
	backoff := time.Second // first retry; doubles up to backoff_max
	for ctx.Err() == nil {
		if r.flight.local.Load() || r.localHalted(ctx) { // the cluster owner's kill switch: lease nothing
			sleep(ctx, time.Second)
			continue
		}
		tok := r.token()
		job, err := r.lease(ctx, tok)
		if err != nil {
			if revokedErr(err) {
				if !r.reenroll(ctx, tok) {
					sleep(ctx, revokedPoll) // re-reads the token file on the next attempt
				}
				backoff = time.Second
				continue
			}
			if ctx.Err() == nil {
				r.log.Warn("lease failed; retrying", "err", err, "in", backoff.String())
				sleep(ctx, backoff)
				backoff = min(backoff*2, r.cfg.BackoffMax.D())
			}
			continue
		}
		backoff = time.Second
		switch {
		case job.Run != nil:
			r.execute(context.WithoutCancel(ctx), job.Run) // a started attack always finishes and tears down
		case job.Task != nil:
			r.executeTask(ctx, job.Task)
		}
	}
}

func (r *Runner) lease(ctx context.Context, tok string) (runnerapi.Lease, error) {
	var l runnerapi.Lease
	err := r.call(ctx, "/lease", tok, runnerapi.LeaseRequest{Version: version.Version, JobSigning: jobsign.Version}, &l)
	if errors.Is(err, errNoContent) {
		return runnerapi.Lease{}, nil
	}
	if err == nil && l.Run != nil && l.Keys != nil {
		r.followKeys(l.Keys)
	}
	return l, err
}

// executeTask runs an integration test or discovery with the runner's own platform identity.
func (r *Runner) executeTask(ctx context.Context, t *runnerapi.Task) {
	log := r.log.With("task", t.ID, "kind", t.Kind, "provider", t.Provider, "attempt", t.Attempt)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if t.Kind == "contain" || t.Kind == "restore" {
		defer r.flight.track("contain:"+t.ID, cancel)()
		res := r.runContain(ctx, t)
		log.Warn("kill switch containment", "err", res.Error)
		r.post(context.WithoutCancel(ctx), log, "/tasks/"+t.ID+"/result", res)
		return
	}
	defer r.flight.track("task:"+t.ID, cancel)()
	if t.Kind == "check_access" {
		res := r.runCheck(ctx, t)
		log.Info("attack-path access check", "err", res.Error)
		r.post(context.WithoutCancel(ctx), log, "/tasks/"+t.ID+"/result", res)
		return
	}
	if t.Kind == "canary" && t.Canary != nil {
		res := runCanaryOp(ctx, t.Canary, r.cfg.TaskTimeout.D())
		log.Info("canary placement", "op", t.Canary.Op, "store", t.Canary.Store, "err", res.Error)
		r.post(context.WithoutCancel(ctx), log, "/placements/"+t.ID+"/result", res)
		return
	}
	res := runTask(ctx, t, r.cfg.TaskTimeout.D())
	if ctx.Err() != nil && res.Error != "" {
		log.Warn("task cancelled by the kill switch")
		return // the server failed the task when it halted
	}
	if res.Error != "" {
		log.Warn("task failed", "err", res.Error)
	} else {
		log.Info("task finished", "targets", len(res.Targets))
	}
	r.post(context.WithoutCancel(ctx), log, "/tasks/"+t.ID+"/result", res)
}

// runCanaryOp writes, rotates, removes or checks a canary with the store credentials of the runner's environment.
func runCanaryOp(ctx context.Context, op *runnerapi.CanaryOp, timeout time.Duration) (res runnerapi.TaskResult) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	defer func() {
		if p := recover(); p != nil {
			res = runnerapi.TaskResult{Error: fmt.Sprintf("store %s panicked: %v", op.Store, p)}
		}
	}()
	out, err := stores.Do(ctx, os.Getenv, op.Op, op.Store, op.Path, op.Secret)
	if err != nil {
		return runnerapi.TaskResult{Error: err.Error()}
	}
	return runnerapi.TaskResult{Canary: &out}
}

func runTask(ctx context.Context, t *runnerapi.Task, timeout time.Duration) (res runnerapi.TaskResult) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	defer func() { // a provider bug must not take the runner down
		if p := recover(); p != nil {
			res = runnerapi.TaskResult{Error: fmt.Sprintf("provider %s panicked: %v", t.Provider, p)}
		}
	}()
	p, ok := integration.Get(t.Provider)
	if !ok {
		return runnerapi.TaskResult{Error: fmt.Sprintf("provider %q is not supported by runner %s; upgrade the runner", t.Provider, version.Version)}
	}
	if t.Rules == nil {
		t.Rules = &integration.Rules{}
	}
	if err := t.Rules.Compile(); err != nil {
		return runnerapi.TaskResult{Error: "detection rules: " + err.Error()}
	}
	env := integration.Env{Config: t.Config, Rules: t.Rules}
	switch t.Kind {
	case "test":
		tr, err := p.Test(ctx, env)
		if err != nil {
			return runnerapi.TaskResult{Error: err.Error()}
		}
		return runnerapi.TaskResult{Test: &tr}
	case "discover":
		targets, err := p.Discover(ctx, env)
		if err != nil {
			return runnerapi.TaskResult{Error: err.Error()}
		}
		return runnerapi.TaskResult{Targets: targets}
	}
	return runnerapi.TaskResult{Error: "unknown task kind " + t.Kind}
}

func (r *Runner) execute(ctx context.Context, job *runnerapi.Job) {
	log := r.log.With("run", job.RunID, "attempt", job.Attempt)
	sc, err := scenario.Parse([]byte(job.ScenarioYAML))
	if err != nil || sc.SHA256 != job.ScenarioSHA256 {
		// refuse rather than run something other than what was approved
		log.Error("scenario rejected: content does not match approved hash", "err", err)
		r.refuse(ctx, log, job, "scenario content does not match the approved hash")
		return
	}
	if why := r.admit(job, sc, time.Now()); why != "" {
		log.Error("run refused", "reason", why)
		r.refuse(ctx, log, job, why)
		return
	}
	log.Info("executing", "scenario", sc.ID, "target", job.Target)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer r.flight.track("run:"+job.RunID, cancel)()
	go r.heartbeat(ctx, cancel, log, job)
	r.setActive(job.RunID, true)
	o := r.engine.Run(ctx, &engine.Job{RunID: job.RunID, Target: job.Target, EgressAllow: job.EgressAllow, ApprovedBy: job.ApprovedBy, Live: job.Live, Scenario: sc})
	r.setActive(job.RunID, false)
	recordOutcome(o)
	log.Info("finished", "verdict", o.Verdict)
	if ctx.Err() != nil {
		return // lease lost or shutting down: the server re-leases the run
	}
	// the canaries go along so the control plane keeps watching for them after the run (late sightings)
	r.post(ctx, log, "/runs/"+job.RunID+"/result", runnerapi.ResultRequest{Outcome: o, Canaries: o.Canaries(), Nonce: job.Nonce})
}

func (r *Runner) setActive(runID string, on bool) {
	r.activeMu.Lock()
	defer r.activeMu.Unlock()
	if r.active == nil {
		r.active = map[string]bool{}
	}
	if on {
		r.active[runID] = true
	} else {
		delete(r.active, runID)
	}
}

// ReapTwins deletes leftover twins (Kubernetes namespaces, Docker containers on the local engine) that carry
// Holdfast's labels and twin marker: this runner's own once their run is no longer executing here, and
// anyone's past their expiry. all deletes every one of them, running or not: the halt switch.
func (r *Runner) ReapTwins(ctx context.Context, all bool) {
	r.activeMu.Lock()
	active := make([]string, 0, len(r.active))
	for id := range r.active {
		active = append(active, id)
	}
	r.activeMu.Unlock()
	deleted, err := sandbox.Reap(ctx, sandbox.ReapPolicy{Active: active, Owner: sandbox.Owner(), All: all})
	if len(deleted) > 0 {
		r.log.Info("reaped leftover twins", "deleted", deleted)
	}
	if err != nil && ctx.Err() == nil {
		r.log.Warn("reaping leftover twins", "err", err)
	}
}

// heartbeat keeps the run's lease while the engine works; losing the lease cancels the run, since another
// runner may now own it.
func (r *Runner) heartbeat(ctx context.Context, cancel context.CancelFunc, log *slog.Logger, job *runnerapi.Job) {
	if job.LeaseSeconds <= 0 {
		return // older control plane
	}
	// at most every 5 s: an aborted run (kill switch) answers 409, a backstop to the halt long-poll
	t := time.NewTicker(min(max(time.Duration(job.LeaseSeconds)*time.Second/3, time.Second), 5*time.Second))
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		err := r.call(ctx, "/runs/"+job.RunID+"/heartbeat", r.token(), runnerapi.Heartbeat{Attempt: job.Attempt}, nil)
		var se *statusErr
		if errors.As(err, &se) && se.code == http.StatusConflict {
			log.Warn("lease lost; abandoning run")
			cancel()
			return
		}
		if err != nil && !errors.Is(err, errNoContent) {
			log.Warn("heartbeat failed", "err", err)
		}
	}
}

// post delivers a result, retrying transient failures; a 4xx means the server refused it for good.
func (r *Runner) post(ctx context.Context, log *slog.Logger, path string, body any) {
	for i, wait := 0, time.Second; i < r.cfg.ResultRetries; i, wait = i+1, min(wait*2, r.cfg.BackoffMax.D()) {
		err := r.call(ctx, path, r.token(), body, nil)
		var se *statusErr
		if err == nil || (errors.As(err, &se) && se.code >= 400 && se.code < 500) {
			if err != nil {
				log.Warn("result refused by server", "err", err)
			}
			return
		}
		log.Warn("posting result failed; retrying", "err", err)
		sleep(ctx, wait)
	}
}

var errNoContent = errors.New("no content")

type statusErr struct {
	code int
	msg  string
}

func (e *statusErr) Error() string { return fmt.Sprintf("server returned %d: %s", e.code, e.msg) }

func (r *Runner) call(ctx context.Context, path, token string, in, out any) error {
	body, _ := json.Marshal(in)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.cfg.Server+runnerapi.Path+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
		if proof := r.proof(path); proof != "" {
			req.Header.Set(runnerapi.ProofHeader, proof)
		}
	}
	resp, err := r.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNoContent {
		return errNoContent
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode >= 300 {
		var e struct{ Error string }
		_ = json.Unmarshal(b, &e) // a non-JSON error body leaves e.Error empty
		return &statusErr{resp.StatusCode, e.Error}
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}

// proof signs a lease or task-result request with the runner key (runnerapi.ProofHeader). The control plane
// requires it only from a runner whose token a halt revoked and which may still run that halt's revocations.
func (r *Runner) proof(path string) string {
	if r.key == nil || r.creds.ClusterID == "" {
		return ""
	}
	now := time.Now()
	var msg string
	if path == "/lease" {
		msg = runnerapi.LeaseProof(r.creds.ClusterID, now)
	} else if id, ok := strings.CutPrefix(path, "/tasks/"); ok && strings.HasSuffix(id, "/result") {
		msg = runnerapi.ResultProof(r.creds.ClusterID, strings.TrimSuffix(id, "/result"), now)
	} else {
		return ""
	}
	sig, err := sign(r.key, []byte(msg))
	if err != nil {
		return ""
	}
	return strconv.FormatInt(now.Unix(), 10) + "." + sig
}

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// httpClient trusts the system roots plus an optional private CA (self-hosted control planes).
func httpClient(cfg *config.Runner) (*http.Client, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("ca_file: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("ca_file %s: no certificates found", cfg.CAFile)
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &http.Client{Timeout: cfg.HTTPTimeout.D(), Transport: tr}, nil
}
