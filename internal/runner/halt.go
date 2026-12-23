package runner

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Karthik-099/holdfast/internal/runnerapi"
	"github.com/Karthik-099/holdfast/pkg/integration"
)

// Kill switch, runner side. Three things stop work in flight:
//   - the control plane: the runner long-polls /runner/v1/halt and cancels what it is told to (or everything,
//     for a halt of its cluster or org), then acknowledges with a signed statement;
//   - a revoked runner token (level 2 halt): 401 from the control plane cancels everything;
//   - the cluster owner, locally: a file state_dir/HALT or, in Kubernetes, the ConfigMap holdfast-runner-halt with
//     halted=true. Both are checked every second and before each lease, and need nothing from the control plane,
//     so they work even if it is compromised or unreachable.
// A cancelled run tears down its twin (the engine's teardown ignores cancellation) and posts no result.

// LocalHaltFile is the name of the local kill file in state_dir.
const LocalHaltFile = "HALT"

// HaltConfigMap is the ConfigMap the runner watches in its own namespace; data.halted = "true" halts it.
const HaltConfigMap = "holdfast-runner-halt"

type inflight struct {
	mu     sync.Mutex
	cancel map[string]context.CancelFunc // "run:<id>" | "task:<id>"
	local  atomic.Bool                   // locally halted: lease nothing
}

func (f *inflight) track(key string, cancel context.CancelFunc) func() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.cancel == nil {
		f.cancel = map[string]context.CancelFunc{}
	}
	f.cancel[key] = cancel
	return func() {
		f.mu.Lock()
		delete(f.cancel, key)
		f.mu.Unlock()
	}
}

func (f *inflight) ids(prefix string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []string{}
	for k := range f.cancel {
		if id, ok := strings.CutPrefix(k, prefix); ok {
			out = append(out, id)
		}
	}
	return out
}

// stop cancels the given keys, or everything when keys is nil, and returns how many runs and tasks it cancelled.
func (f *inflight) stop(keys []string) (runs, tasks int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for k, cancel := range f.cancel {
		if keys == nil || containsKey(keys, k) {
			cancel()
			delete(f.cancel, k)
			if strings.HasPrefix(k, "run:") {
				runs++
			} else {
				tasks++
			}
		}
	}
	return runs, tasks
}

// stopWork cancels every run and task but not containment ("contain:" keys): the control plane hands out
// containment during a halt on purpose (incident response), and a credential revocation must not be cut off by
// the halt that queued it. The cluster owner's local kill switch still stops everything.
func (f *inflight) stopWork() (runs, tasks int) {
	return f.stop(append(prefixed("run:", f.ids("run:")), prefixed("task:", f.ids("task:"))...))
}

func containsKey(keys []string, k string) bool {
	for _, x := range keys {
		if x == k {
			return true
		}
	}
	return false
}

func prefixed(prefix string, ids []string) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = prefix + id
	}
	return out
}

// watchHalts long-polls the control plane for halts until ctx ends.
func (r *Runner) watchHalts(ctx context.Context) {
	backoff := time.Second
	for ctx.Err() == nil {
		if r.flight.local.Load() {
			sleep(ctx, time.Second)
			continue
		}
		var st runnerapi.HaltState
		err := r.call(ctx, "/halt", r.token(), runnerapi.HaltWatch{Runs: r.flight.ids("run:"), Tasks: r.flight.ids("task:")}, &st)
		var se *statusErr
		switch {
		case errors.As(err, &se) && se.code == http.StatusUnauthorized:
			if runs, tasks := r.flight.stopWork(); runs+tasks > 0 {
				r.log.Warn("runner token revoked (kill switch level 2?): cancelled everything in flight", "runs", runs, "tasks", tasks)
			}
			sleep(ctx, revokedPoll) // the workers re-enrol; pick the new token up promptly
			continue
		case errors.As(err, &se) && se.code == http.StatusNotFound:
			sleep(ctx, time.Minute) // control plane without the kill switch
			continue
		case err != nil && !errors.Is(err, errNoContent):
			if ctx.Err() == nil {
				sleep(ctx, backoff)
				backoff = min(backoff*2, r.cfg.BackoffMax.D())
			}
			continue
		}
		backoff = time.Second
		r.applyHalt(ctx, &st)
	}
}

func (r *Runner) applyHalt(ctx context.Context, st *runnerapi.HaltState) {
	var runs, tasks int
	if st.Halted {
		runs, tasks = r.flight.stopWork()
		r.log.Warn("kill switch: cluster halted; cancelled everything in flight", "halt", st.HaltID, "level", st.Level, "reason", st.Reason, "runs", runs, "tasks", tasks)
	} else if len(st.CancelRuns)+len(st.CancelTasks) > 0 {
		runs, tasks = r.flight.stop(append(prefixed("run:", st.CancelRuns), prefixed("task:", st.CancelTasks)...))
		r.log.Warn("kill switch: cancelled halted work", "runs", runs, "tasks", tasks)
	}
	if st.Halted {
		r.ack(ctx, st.HaltID, runs, tasks, false)
		go r.ReapTwins(context.WithoutCancel(ctx), false) // backstop: the engine tears down cancelled twins itself
	}
	if st.Drill != "" {
		r.log.Info("kill switch drill received; acknowledging", "halt", st.Drill)
		r.ack(ctx, st.Drill, 0, 0, true)
	}
}

// sign returns base64(ASN.1 ECDSA over SHA-256(payload)) with the runner's attestation key.
func sign(key crypto.Signer, payload []byte) (string, error) {
	h := sha256.Sum256(payload)
	sig, err := key.Sign(rand.Reader, h[:], crypto.SHA256)
	return base64.StdEncoding.EncodeToString(sig), err
}

func (r *Runner) ack(ctx context.Context, haltID string, runs, tasks int, drill bool) {
	b, _ := json.Marshal(runnerapi.HaltAckPayload{HaltID: haltID, ClusterID: r.creds.ClusterID, ReceivedAt: time.Now().UTC().Format(time.RFC3339Nano),
		CancelledRuns: runs, CancelledTasks: tasks, Drill: drill})
	sig, err := sign(r.key, b)
	if err != nil {
		r.log.Error("sign halt ack", "err", err)
		return
	}
	if err := r.call(ctx, "/halt/ack", r.token(), runnerapi.HaltAck{HaltID: haltID, Payload: string(b), Signature: sig}, nil); err != nil && !errors.Is(err, errNoContent) {
		r.log.Warn("halt ack failed", "halt", haltID, "err", err)
	}
}

// watchLocal checks the cluster owner's local kill switches every second.
func (r *Runner) watchLocal(ctx context.Context) {
	for ctx.Err() == nil {
		halted := r.localHalted(ctx)
		if halted && !r.flight.local.Swap(true) {
			runs, tasks := r.flight.stop(nil)
			r.log.Warn("local kill switch on: cancelled everything and leasing nothing", "runs", runs, "tasks", tasks)
			go r.ReapTwins(context.WithoutCancel(ctx), false)
		} else if !halted && r.flight.local.Swap(false) {
			r.log.Info("local kill switch off: leasing again")
		}
		if halted {
			r.flight.stop(nil) // nothing may start while halted, even work leased in the same instant
		}
		sleep(ctx, time.Second)
	}
}

// localHalted reports whether state_dir/HALT exists or the halt ConfigMap says halted=true. An unreadable
// ConfigMap (missing RBAC, API down) does not halt: the file is the fallback that always works.
func (r *Runner) localHalted(ctx context.Context) bool {
	if _, err := os.Stat(filepath.Join(r.cfg.StateDir, LocalHaltFile)); err == nil {
		return true
	}
	if r.kube == nil {
		return false
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	halted, err := r.kube.halted(cctx)
	if err != nil && !errors.Is(err, errNoConfigMap) {
		r.log.Debug("halt configmap", "err", err)
	}
	return halted
}

var errNoConfigMap = errors.New("no halt configmap")

type kubeHalt struct {
	url, token string
	http       *http.Client
}

// newKubeHalt uses the pod's service account; nil outside Kubernetes.
func newKubeHalt() *kubeHalt {
	const sa = "/var/run/secrets/kubernetes.io/serviceaccount"
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	tok, err := os.ReadFile(sa + "/token")
	if host == "" || err != nil {
		return nil
	}
	ns := os.Getenv("POD_NAMESPACE")
	if ns == "" {
		b, _ := os.ReadFile(sa + "/namespace")
		ns = strings.TrimSpace(string(b))
	}
	pool := x509.NewCertPool()
	if ca, err := os.ReadFile(sa + "/ca.crt"); err == nil {
		pool.AppendCertsFromPEM(ca)
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	return &kubeHalt{url: "https://" + host + ":" + port + "/api/v1/namespaces/" + ns + "/configmaps/" + HaltConfigMap,
		token: strings.TrimSpace(string(tok)), http: &http.Client{Transport: tr}}
}

func (k *kubeHalt) halted(ctx context.Context) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.url, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+k.token)
	resp, err := k.http.Do(req)
	if err != nil {
		return false, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return false, errNoConfigMap
	}
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("configmap: %s", resp.Status)
	}
	var cm struct {
		Data map[string]string `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&cm); err != nil {
		return false, err
	}
	return strings.EqualFold(strings.TrimSpace(cm.Data["halted"]), "true"), nil
}

// runContain performs a contain or restore task and signs what it did.
func (r *Runner) runContain(ctx context.Context, t *runnerapi.Task) runnerapi.TaskResult {
	ctx, cancel := context.WithTimeout(ctx, r.cfg.TaskTimeout.D())
	defer cancel()
	if t.Contain == nil {
		return runnerapi.TaskResult{Error: "containment details missing"}
	}
	p, ok := integration.Get(t.Provider)
	c, can := p.(integration.Container)
	if !ok || !can {
		return runnerapi.TaskResult{Error: fmt.Sprintf("provider %q cannot contain agents in this runner version", t.Provider)}
	}
	env := integration.Env{Config: t.Config, Rules: &integration.Rules{}}
	job := integration.Containment{Action: t.Contain.Action, Target: t.Contain.Target, Params: t.Contain.Params, Previous: t.Contain.Previous, DryRun: t.Contain.DryRun}
	var prev map[string]any
	var err error
	if t.Kind == "restore" {
		err = c.Restore(ctx, env, job)
	} else {
		prev, err = c.Contain(ctx, env, job)
	}
	stmt := map[string]any{"containment_id": t.Contain.ID, "kind": t.Kind, "action": t.Contain.Action, "target": t.Contain.Target.Ref,
		"previous": prev, "dry_run": t.Contain.DryRun, "cluster_id": r.creds.ClusterID, "at": time.Now().UTC().Format(time.RFC3339Nano)}
	if err != nil {
		res := runnerapi.TaskResult{Error: err.Error()}
		if len(prev) == 0 {
			return res
		}
		// partial contain: what was changed is kept so it can be restored, and signed like a success (the control
		// plane hands previous state back to restore, so it must come from this runner)
		stmt["failed"], stmt["error"] = true, err.Error()
		b, _ := json.Marshal(stmt)
		if sig, serr := sign(r.key, b); serr == nil {
			res.Contain = &runnerapi.ContainResult{Previous: prev, Payload: string(b), Signature: sig}
		}
		return res
	}
	b, _ := json.Marshal(stmt)
	sig, err := sign(r.key, b)
	if err != nil {
		return runnerapi.TaskResult{Error: "sign: " + err.Error()}
	}
	return runnerapi.TaskResult{Contain: &runnerapi.ContainResult{Previous: prev, Payload: string(b), Signature: sig}}
}
