package runner

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"time"

	"github.com/Karthik-099/holdfast/internal/jobsign"
	"github.com/Karthik-099/holdfast/internal/runnerapi"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

// signedRequired: require_signed_jobs true, or auto and this runner enrolled with signed jobs.
func (r *Runner) signedRequired() bool {
	return r.cfg.RequireSignedJobs == "true" || (r.cfg.RequireSignedJobs != "false" && r.creds.RequireSignedJobs)
}

// followKeys updates the pinned job-signing keys from the key set sent with a lease: only a set signed by a key
// already pinned is accepted (a rotation). A runner enrolled before signed jobs pins the first set it sees (trust on
// first use over its authenticated channel) and says so.
func (r *Runner) followKeys(set *runnerapi.KeySet) {
	r.keysMu.Lock()
	defer r.keysMu.Unlock()
	pinned := jobsign.Decode(r.creds.JobKeys)
	var next jobsign.Pinned
	var err error
	switch {
	case len(pinned) > 0:
		next, err = pinned.Endorsed(set)
	case !r.creds.RequireSignedJobs:
		next, err = jobsign.PinnedFrom(set)
		if err == nil {
			r.log.Warn("pinning the control plane's job-signing keys on first use; re-enroll the runner to pin them at enrolment instead")
		}
	default:
		return
	}
	if err != nil {
		r.log.Warn("ignoring job-signing key set", "err", err)
		return
	}
	if enc := next.Encode(); !slices.Equal(enc, r.creds.JobKeys) {
		r.creds.JobKeys = enc
		if err := r.saveCreds(); err != nil { // atomic: a crash mid-write must not lose the runner token
			r.log.Error("saving pinned job-signing keys", "err", err)
		}
		r.log.Info("job-signing keys pinned", "keys", len(next))
	}
}

// admit decides whether this runner executes a leased run: the control plane's signature (when required) and the
// cluster owner's local policy. It returns the refusal reason, or "".
func (r *Runner) admit(job *runnerapi.Job, sc *scenario.Scenario, now time.Time) string {
	r.keysMu.Lock()
	pinned := jobsign.Decode(r.creds.JobKeys)
	r.keysMu.Unlock()
	var approvers []string
	if job.ApprovedBy != "" {
		approvers = []string{job.ApprovedBy}
	}
	pl, err := pinned.Verify(job, r.creds.ClusterID, sc.ID, now)
	// a legacy runner that has pinned keys (on first use) requires signatures from then on: otherwise whoever could
	// forge a job would simply send it unsigned
	strict := r.signedRequired() || len(pinned) > 0 && r.cfg.RequireSignedJobs != "false"
	switch {
	case err == nil && pl.Nonce != "":
		if err := markSeen(r.cfg.StateDir, pl.Nonce, pl.ExpiresAt.Add(jobsign.Skew), now); errors.Is(err, errReplayed) {
			return "replayed job"
		} else if err != nil {
			return "job replay check: " + err.Error()
		}
		approvers = pl.Approvers
	case err == nil && strict:
		// transition: an older control plane signs v1 jobs without a nonce; set require_signed_jobs: false until it is upgraded
		return "job signature: v1 job has no replay nonce; upgrade the control plane"
	case err == nil:
		r.log.Warn("running a v1 signed job without replay protection: require_signed_jobs is off", "run", job.RunID)
		approvers = pl.Approvers
	case strict:
		return "job signature: " + err.Error()
	default:
		r.log.Warn("running a job without a valid signature: require_signed_jobs is off", "run", job.RunID, "err", err)
	}
	pol, err := LoadLocalPolicy(r.cfg.PolicyFile) // re-read: a ConfigMap update applies to the next run
	if err != nil {
		return err.Error()
	}
	if why := pol.Check(job, sc, r.creds.ClusterName, approvers, now); why != "" {
		return "local policy: " + why
	}
	return ""
}

// refuse tells the control plane this runner will not execute the run, so it fails with the reason at once.
func (r *Runner) refuse(ctx context.Context, log *slog.Logger, job *runnerapi.Job, reason string) {
	r.post(ctx, log, "/runs/"+job.RunID+"/refuse", runnerapi.Refusal{Attempt: job.Attempt, Reason: reason, Nonce: job.Nonce})
}
