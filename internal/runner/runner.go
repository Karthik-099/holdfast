// Package runner is the data-plane agent: it dials out to the control plane, leases approved runs,
// executes them with the engine and returns signed results. It needs no inbound network access.
package runner

import (
	"bytes"
	"context"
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
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/internal/config"
	"github.com/Karthik-099/holdfast/internal/runnerapi"
	_ "github.com/Karthik-099/holdfast/pkg/agent/providers"
	"github.com/Karthik-099/holdfast/pkg/driver"
	"github.com/Karthik-099/holdfast/pkg/engine"
	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/integration"
	_ "github.com/Karthik-099/holdfast/pkg/integration/providers"
	"github.com/Karthik-099/holdfast/pkg/observe"
	"github.com/Karthik-099/holdfast/pkg/observe/tetragon"
	_ "github.com/Karthik-099/holdfast/pkg/sandbox/providers"
	"github.com/Karthik-099/holdfast/pkg/scenario"
	"github.com/Karthik-099/holdfast/pkg/version"
)

type creds struct {
	Server      string `json:"server"`
	ClusterID   string `json:"cluster_id"`
	ClusterName string `json:"cluster_name"`
	RunnerToken string `json:"runner_token"`
}

type Runner struct {
	cfg    *config.Runner
	log    *slog.Logger
	creds  creds
	key    *ecdsa.PrivateKey
	engine *engine.Engine
	http   *http.Client
}

func New(ctx context.Context, cfg *config.Runner, log *slog.Logger) (*Runner, error) {
	cfg.Server = strings.TrimRight(cfg.Server, "/")
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, err
	}
	key, err := evidence.LoadOrCreateKey(filepath.Join(cfg.StateDir, "signing.key"))
	if err != nil {
		return nil, err
	}
	client, err := httpClient(cfg)
	if err != nil {
		return nil, err
	}
	r := &Runner{cfg: cfg, log: log, key: key, http: client}
	if err := r.loadOrEnroll(ctx); err != nil {
		return nil, err
	}
	r.engine = &engine.Engine{Driver: driver.Simulated{}, Key: key, Cluster: r.creds.ClusterName, SinkAddr: cfg.SinkAddr, SinkURL: cfg.SinkURL, DNSAddr: cfg.DNSAddr, DNSZone: cfg.DNSZone}
	if t := cfg.Tetragon; t.ExportPath != "" || t.Namespace != "" {
		// kernel connects name IPs while connect rules name hosts: merging them would breach every allowed call
		src := &tetragon.Source{ExportPath: t.ExportPath, Namespace: t.Namespace, Kinds: []observe.Kind{observe.Exec, observe.FileOpen}}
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
	if r.cfg.EnrollToken == "" {
		return errors.New("not enrolled: set HOLDFAST_ENROLL_TOKEN (create one under Clusters in the UI)")
	}
	var out runnerapi.EnrollResponse
	err := r.call(ctx, "/enroll", "", runnerapi.EnrollRequest{EnrollToken: r.cfg.EnrollToken, PublicKey: evidence.PublicKeyPEM(&r.key.PublicKey), Version: version.Version}, &out)
	if err != nil {
		return fmt.Errorf("enroll: %w", err)
	}
	r.creds = creds{Server: r.cfg.Server, ClusterID: out.ClusterID, ClusterName: out.ClusterName, RunnerToken: out.RunnerToken}
	b, _ := json.MarshalIndent(r.creds, "", "  ")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		return err
	}
	r.log.Info("enrolled", "cluster", out.ClusterName, "key_id", evidence.KeyID(&r.key.PublicKey))
	return nil
}

// Run starts the workers and blocks until ctx is cancelled. In-flight runs finish before it returns.
func (r *Runner) Run(ctx context.Context) {
	r.log.Info("runner started", "cluster", r.creds.ClusterName, "server", r.cfg.Server, "workers", r.cfg.Workers)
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
		job, err := r.lease(ctx)
		if err != nil {
			if ctx.Err() == nil {
				r.log.Warn("lease failed; retrying", "err", err, "in", backoff)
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

func (r *Runner) lease(ctx context.Context) (runnerapi.Lease, error) {
	var l runnerapi.Lease
	err := r.call(ctx, "/lease", r.creds.RunnerToken, runnerapi.LeaseRequest{Version: version.Version}, &l)
	if errors.Is(err, errNoContent) {
		return runnerapi.Lease{}, nil
	}
	return l, err
}

// executeTask runs an integration test or discovery with the runner's own platform identity.
func (r *Runner) executeTask(ctx context.Context, t *runnerapi.Task) {
	log := r.log.With("task", t.ID, "kind", t.Kind, "provider", t.Provider, "attempt", t.Attempt)
	res := runTask(ctx, t, r.cfg.TaskTimeout.D())
	if res.Error != "" {
		log.Warn("task failed", "err", res.Error)
	} else {
		log.Info("task finished", "targets", len(res.Targets))
	}
	r.post(context.WithoutCancel(ctx), log, "/tasks/"+t.ID+"/result", res)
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
		// refuse rather than run something other than what was approved; the lease expires and the run fails INCONCLUSIVE
		log.Error("scenario rejected: content does not match approved hash", "err", err)
		return
	}
	log.Info("executing", "scenario", sc.ID, "target", job.Target)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go r.heartbeat(ctx, cancel, log, job)
	o := r.engine.Run(ctx, &engine.Job{RunID: job.RunID, Target: job.Target, EgressAllow: job.EgressAllow, ApprovedBy: job.ApprovedBy, Live: job.Live, Scenario: sc})
	log.Info("finished", "verdict", o.Verdict)
	if ctx.Err() != nil {
		return // lease lost or shutting down: the server re-leases the run
	}
	r.post(ctx, log, "/runs/"+job.RunID+"/result", runnerapi.ResultRequest{Outcome: o})
}

// heartbeat keeps the run's lease while the engine works; losing the lease cancels the run, since another
// runner may now own it.
func (r *Runner) heartbeat(ctx context.Context, cancel context.CancelFunc, log *slog.Logger, job *runnerapi.Job) {
	if job.LeaseSeconds <= 0 {
		return // older control plane
	}
	t := time.NewTicker(max(time.Duration(job.LeaseSeconds)*time.Second/3, 5*time.Second))
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		err := r.call(ctx, "/runs/"+job.RunID+"/heartbeat", r.creds.RunnerToken, runnerapi.Heartbeat{Attempt: job.Attempt}, nil)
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
		err := r.call(ctx, path, r.creds.RunnerToken, body, nil)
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
