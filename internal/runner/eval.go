package runner

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/Karthik-099/holdfast/internal/jobsign"
	"github.com/Karthik-099/holdfast/internal/runnerapi"
	"github.com/Karthik-099/holdfast/pkg/bench"
	"github.com/Karthik-099/holdfast/pkg/scenario"
	"github.com/Karthik-099/holdfast/pkg/sim"
	"github.com/Karthik-099/holdfast/pkg/version"
)

// Eval jobs are leased like attack runs so calls to the customer's agent leave from the customer's network.

const maxEvalAudioTotal = 64 << 20 // all recordings of one result

// admitEval decides whether this runner executes a leased eval: the signature (when required), replay, the
// suite's hash and the cluster owner's local policy. Evals carry no approvers, so min_approvals refuses them.
func (r *Runner) admitEval(j *runnerapi.EvalJob, now time.Time) (*sim.Suite, string) {
	r.keysMu.Lock()
	pinned := jobsign.Decode(r.creds.JobKeys)
	r.keysMu.Unlock()
	strict := r.signedRequired() || len(pinned) > 0 && r.cfg.RequireSignedJobs != "false"
	pl, err := pinned.VerifyEval(j, r.creds.ClusterID, now)
	switch {
	case err == nil:
		if err := markSeen(r.cfg.StateDir, pl.Nonce, pl.ExpiresAt.Add(jobsign.Skew), now); errors.Is(err, errReplayed) {
			return nil, "replayed eval job"
		} else if err != nil {
			return nil, "eval replay check: " + err.Error()
		}
	case strict:
		return nil, "eval job signature: " + err.Error()
	default:
		r.log.Warn("running an eval without a valid signature: require_signed_jobs is off", "eval", j.ID, "err", err)
	}
	lib, err := sim.BuiltinPersonas()
	if err != nil {
		return nil, err.Error()
	}
	s, err := sim.ParseSuite([]byte(j.SuiteYAML), lib)
	if err != nil || s.SHA256 != j.SuiteSHA256 || s.ID != j.SuiteID {
		return nil, "suite content does not match the approved hash"
	}
	if j.Target == nil {
		return nil, "eval job has no target"
	}
	pol, err := LoadLocalPolicy(r.cfg.PolicyFile)
	if err != nil {
		return nil, err.Error()
	}
	agent := cmp.Or(j.Target.Name, j.AgentID)
	if why := pol.Check(&runnerapi.Job{Target: agent}, &scenario.Scenario{ID: s.ID, Tags: []string{"eval"}, Severity: "low"}, r.creds.ClusterName, nil, now); why != "" {
		return nil, "local policy: " + why
	}
	return s, ""
}

// Polling intervals of the eval lease loop; variables so tests can shorten them.
var (
	evalIdle        = 5 * time.Second // after 204: no eval for this cluster
	evalUnsupported = 5 * time.Minute // after 404: the control plane predates eval jobs
)

// evalWorker leases and executes eval jobs, one at a time, beside the run workers.
func (r *Runner) evalWorker(ctx context.Context) {
	backoff := time.Second
	for ctx.Err() == nil {
		if r.flight.local.Load() || r.localHalted(ctx) {
			sleep(ctx, time.Second)
			continue
		}
		var l runnerapi.EvalLease
		err := r.call(ctx, "/eval/lease", r.token(), runnerapi.LeaseRequest{Version: version.Version, JobSigning: jobsign.Version}, &l)
		var se *statusErr
		switch {
		case errors.Is(err, errNoContent) || err == nil && l.Job == nil:
			sleep(ctx, evalIdle)
		case errors.As(err, &se) && se.code == http.StatusNotFound:
			sleep(ctx, evalUnsupported)
		case err != nil:
			if ctx.Err() == nil {
				r.log.Debug("eval lease failed; retrying", "err", err, "in", backoff.String())
				sleep(ctx, backoff)
				backoff = min(backoff*2, r.cfg.BackoffMax.D())
			}
		default:
			backoff = time.Second
			if l.Keys != nil {
				r.followKeys(l.Keys)
			}
			r.executeEval(ctx, l.Job)
		}
	}
}

// executeEval admits, runs, signs and returns one eval. A lost lease (409) or a halt cancels it without a result.
func (r *Runner) executeEval(ctx context.Context, j *runnerapi.EvalJob) {
	log := r.log.With("eval", j.ID, "attempt", j.Attempt)
	refuse := func(why string) {
		log.Error("eval refused", "reason", why)
		r.post(context.WithoutCancel(ctx), log, "/eval/"+j.ID+"/refuse", runnerapi.Refusal{Attempt: j.Attempt, Reason: why, Nonce: j.Nonce})
	}
	s, why := r.admitEval(j, time.Now())
	if why != "" {
		refuse(why)
		return
	}
	t, err := bench.NewTarget(bench.TargetSpec{Provider: j.Target.Adapter, Config: j.Target.Config})
	if err != nil {
		refuse("target: " + err.Error())
		return
	}
	dir, err := os.MkdirTemp(r.cfg.StateDir, "eval-")
	if err != nil {
		refuse(err.Error())
		return
	}
	defer func() { _ = os.RemoveAll(dir) }()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer r.flight.track("task:eval-"+j.ID, cancel)() // the kill switch stops it like any task
	go r.evalHeartbeat(ctx, cancel, log, j)
	log.Info("evaluating", "suite", s.ID, "target", t.ID())
	// shortcut: the eval job carries no judge, so judge:* metrics come back undecided; add one to the job to grade them
	run, err := bench.RunEval(ctx, s, t, bench.EvalOptions{ExtraMetrics: j.Metrics, RunID: j.ID,
		Sim: sim.Options{Seed: j.Seed, Mode: j.Mode, Repeats: j.Repeats, Concurrency: min(max(j.Concurrency, 0), 16), RecordDir: dir, AgentID: j.AgentID}})
	if ctx.Err() != nil {
		log.Warn("eval cancelled (lease lost or halted)")
		return
	}
	if err != nil {
		refuse("eval failed: " + err.Error())
		return
	}
	res := runnerapi.EvalResult{Summary: run.Summary, Conversations: run.Conversations}
	total := 0
	for i := range run.Conversations {
		c := &run.Conversations[i]
		b, err := os.ReadFile(c.AudioPath) //nolint:gosec // G304: a recording this eval wrote in its own temp dir
		if c.AudioPath == "" || err != nil || len(b) > runnerapi.MaxEvalAudio || total+len(b) > maxEvalAudioTotal {
			continue
		}
		if res.Audio == nil {
			res.Audio = map[string]string{}
		}
		res.Audio[c.ID] = base64.StdEncoding.EncodeToString(b)
		total += len(b)
	}
	body, err := json.Marshal(res)
	if err != nil {
		refuse("eval result: " + err.Error())
		return
	}
	env, err := runnerapi.SignEvalResult(runnerapi.EvalPredicate{JobID: j.ID, ClusterID: r.creds.ClusterID, Nonce: j.Nonce, SuiteSHA256: j.SuiteSHA256,
		Finished: time.Now().UTC()}, body, r.key)
	if err != nil {
		refuse("signing the result: " + err.Error())
		return
	}
	log.Info("eval finished", "conversations", run.Summary.Conversations, "pass_rate", run.Summary.PassRate)
	r.post(ctx, log, "/eval/"+j.ID+"/result", runnerapi.EvalResultRequest{Result: body, Envelope: env, Nonce: j.Nonce})
}

// evalHeartbeat keeps the eval's lease; a 409 means another runner may own it now, so the eval stops.
func (r *Runner) evalHeartbeat(ctx context.Context, cancel context.CancelFunc, log *slog.Logger, j *runnerapi.EvalJob) {
	lease := time.Duration(cmp.Or(j.LeaseSeconds, 60)) * time.Second
	t := time.NewTicker(min(max(lease/3, time.Second), 5*time.Second))
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		err := r.call(ctx, "/eval/"+j.ID+"/heartbeat", r.token(), runnerapi.EvalHeartbeat{Attempt: j.Attempt}, nil)
		var se *statusErr
		if errors.As(err, &se) && se.code == http.StatusConflict {
			log.Warn("eval lease lost; abandoning")
			cancel()
			return
		}
		if err != nil && !errors.Is(err, errNoContent) && ctx.Err() == nil {
			log.Warn("eval heartbeat failed", "err", err)
		}
	}
}
