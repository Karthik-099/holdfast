package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/jobsign"
	"github.com/Karthik-099/holdfast/internal/runnerapi"
	"github.com/Karthik-099/holdfast/pkg/conv"
	"github.com/Karthik-099/holdfast/pkg/evidence"
)

// Eval jobs on the runner channel: the same token, lease TTL, attempts, SKIP LOCKED hand-out, halt checks and signed
// v2 jobs (with a nonce the result must carry) as attack runs.

const evalConcurrency = 4

// runnerEvalLease hands out the next queued eval run of this cluster (204 when there is none).
func (s *Server) runnerEvalLease(w http.ResponseWriter, r *http.Request) error {
	id, err := s.runnerAuth(r, "")
	if err != nil {
		return err
	}
	if id.Suspended {
		return errf(http.StatusForbidden, "organisation suspended")
	}
	job, err := s.leaseEval(r.Context(), id)
	if err != nil {
		return err
	}
	if job == nil {
		w.WriteHeader(http.StatusNoContent)
		return nil
	}
	return writeJSON(w, http.StatusOK, runnerapi.EvalLease{Job: job, Keys: &s.jobs.Keys})
}

func (s *Server) leaseEval(ctx context.Context, id *runnerIdentity) (job *runnerapi.EvalJob, err error) {
	err = s.DB.InOrg(ctx, id.OrgID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE eval_runs SET status='failed', finished_at=now(), lease_until=NULL,
			error=format('runner did not report a result after %s leases', $2::int)
			WHERE cluster_id=$1 AND status='leased' AND lease_until < now() AND attempts >= $2`, id.ClusterID, s.Cfg.Runner.MaxAttempts)
		if err != nil {
			return err
		}
		mEvalRuns.Add(float64(tag.RowsAffected()), "failed")
		skipAll, skipAgents, err := leaseExclusions(ctx, tx, id.OrgID, id.ClusterID, time.Now())
		if err != nil || skipAll { // run windows: nothing on this cluster may start now
			return err
		}
		j := runnerapi.EvalJob{Org: id.OrgID, Concurrency: evalConcurrency, Nonce: jobsign.NewNonce(), LeaseSeconds: int(s.Cfg.Runner.LeaseTTL.D().Seconds())}
		err = tx.QueryRow(ctx, `UPDATE eval_runs SET status='leased', attempts=attempts+1, lease_until=now()+$2::interval,
			started_at=coalesce(started_at, now()), lease_nonce=$3
			WHERE id = (SELECT id FROM eval_runs WHERE cluster_id=$1 AND (status='queued' OR (status='leased' AND lease_until < now()))
			            AND NOT hf_halted(org_id, cluster_id::text, agent_id, '{}'::text[]) AND agent_id <> ALL($4::text[])
			            ORDER BY created_at FOR UPDATE SKIP LOCKED LIMIT 1)
			RETURNING id::text, suite_id, suite_yaml, suite_sha256, agent_id, mode, repeats, seed, attempts`,
			id.ClusterID, s.Cfg.Runner.LeaseTTL.D().String(), j.Nonce, skipAgents).
			Scan(&j.ID, &j.SuiteID, &j.SuiteYAML, &j.SuiteSHA256, &j.AgentID, &j.Mode, &j.Repeats, &j.Seed, &j.Attempt)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if j.Target, err = s.evalTarget(ctx, tx, j.AgentID); errors.Is(err, pgx.ErrNoRows) { // deleted since it was queued
			_, err = tx.Exec(ctx, `UPDATE eval_runs SET status='failed', error='agent was deleted', finished_at=now(), lease_until=NULL WHERE id::text=$1`, j.ID)
			return err
		} else if err != nil {
			return err
		}
		pl := jobsign.EvalPayloadOf(&j, id.ClusterID)
		now := time.Now().UTC()
		pl.IssuedAt, pl.ExpiresAt = now, now.Add(s.Cfg.Runner.LeaseTTL.D())
		if j.Signed, err = s.jobs.SignEval(&pl); err != nil {
			return err
		}
		job = &j
		return nil
	})
	return job, err
}

// evalTarget loads and decrypts the agent an eval job talks to. Credentials travel only to the runner of the
// agent's cluster, like live attack runs.
func (s *Server) evalTarget(ctx context.Context, tx pgx.Tx, agentID string) (*runnerapi.EvalTarget, error) {
	var t runnerapi.EvalTarget
	var cfg map[string]string
	var blob []byte
	if err := tx.QueryRow(ctx, `SELECT name, adapter, config, secrets, environment FROM agents WHERE id::text=$1`, agentID).
		Scan(&t.Name, &t.Adapter, &cfg, &blob, &t.Environment); err != nil {
		return nil, err
	}
	all, err := s.unseal(agentID, cfg, blob)
	if err != nil {
		return nil, err
	}
	t.Config, _, _ = splitConfig(all)
	return &t, nil
}

func (s *Server) runnerEvalHeartbeat(w http.ResponseWriter, r *http.Request) error {
	id, err := s.runnerAuth(r, "")
	if err != nil {
		return err
	}
	var in runnerapi.EvalHeartbeat
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	if id.Suspended {
		return errf(http.StatusConflict, "organisation suspended")
	}
	return s.DB.InOrg(r.Context(), id.OrgID, func(tx pgx.Tx) error {
		// a halt covering the run makes the lease lost, so the runner stops calling the agent
		tag, err := tx.Exec(r.Context(), `UPDATE eval_runs SET lease_until=now()+$4::interval
			WHERE id::text=$1 AND cluster_id=$2 AND status='leased' AND attempts=$3 AND NOT hf_halted(org_id, cluster_id::text, agent_id, '{}'::text[])`,
			r.PathValue("id"), id.ClusterID, in.Attempt, s.Cfg.Runner.LeaseTTL.D().String())
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errf(http.StatusConflict, "lease lost")
		}
		w.WriteHeader(http.StatusNoContent)
		return nil
	})
}

func (s *Server) runnerEvalResult(w http.ResponseWriter, r *http.Request) error {
	id, err := s.runnerAuth(r, "")
	if err != nil {
		return err
	}
	var in runnerapi.EvalResultRequest
	if err := readJSONMax(r, &in, s.Cfg.Runner.MaxResultBytes); err != nil {
		return err
	}
	pub, err := evidence.ParsePublicKey([]byte(id.PublicKey))
	if err != nil {
		return errf(http.StatusUnauthorized, "cluster has no valid signing key; re-enroll the runner")
	}
	pred, err := runnerapi.VerifyEvalResult(in.Envelope, pub, in.Result)
	if err != nil {
		return errf(http.StatusBadRequest, "eval result signature does not verify against this cluster's key: %v", err)
	}
	var res runnerapi.EvalResult
	if err := json.Unmarshal(in.Result, &res); err != nil {
		return errf(http.StatusBadRequest, "result: %v", err)
	}
	if len(res.Conversations) > maxEvalConvs {
		return errf(http.StatusBadRequest, "more than %d conversations", maxEvalConvs)
	}
	audio := map[string][]byte{}
	for cid, b64 := range res.Audio {
		b, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || len(b) > runnerapi.MaxEvalAudio {
			return errf(http.StatusBadRequest, "audio of %s: not base64 or larger than %d bytes", cid, runnerapi.MaxEvalAudio)
		}
		audio[cid] = b
	}
	runID := r.PathValue("id")
	var sum conv.RunSummary
	err = s.DB.InOrg(r.Context(), id.OrgID, func(tx pgx.Tx) error {
		var status, cluster, sha, suite, agent, version, mode string
		var nonce *string
		if err := tx.QueryRow(r.Context(), `SELECT status, coalesce(cluster_id::text,''), lease_nonce, suite_sha256, suite_id, agent_id, agent_version, mode
			FROM eval_runs WHERE id::text=$1 FOR UPDATE`, runID).Scan(&status, &cluster, &nonce, &sha, &suite, &agent, &version, &mode); err != nil {
			return err
		}
		switch {
		case cluster != id.ClusterID:
			return errNotFound
		case status != "leased":
			return errf(http.StatusConflict, "eval run is %s; result discarded", status)
		case nonce == nil || *nonce != in.Nonce || pred.Nonce != in.Nonce: // a superseded or replayed lease
			return errf(http.StatusConflict, "result is not for the current lease of this eval run; discarded")
		case pred.JobID != runID || pred.ClusterID != id.ClusterID || pred.SuiteSHA256 != sha:
			return errf(http.StatusBadRequest, "signed result is for a different eval run, cluster or suite version")
		}
		var err error
		if sum, err = s.storeRunConversations(r.Context(), tx, id.OrgID, runID, suite, agent, version, mode, res.Conversations, audio); err != nil {
			return err
		}
		return audit(r.Context(), tx, id.OrgID, "runner:"+id.ClusterName, "eval.run.complete", "eval_run/"+runID,
			map[string]any{"conversations": sum.Conversations, "pass_rate": sum.PassRate, "key_id": in.Envelope.Signatures[0].KeyID})
	})
	if err != nil {
		return err
	}
	observeEvalRun(sum, "done")
	return writeJSON(w, http.StatusOK, map[string]string{"status": "recorded"})
}

// observeEvalRun updates the holdfast_eval_* metrics for a finished run.
func observeEvalRun(sum conv.RunSummary, outcome string) {
	mEvalRuns.Inc(outcome)
	mEvalPassRate.Set(sum.PassRate, sum.AgentID, sum.Suite)
	if a, ok := sum.Metrics["latency_p95"]; ok {
		mEvalLatencyP95.Set(a.P95, sum.AgentID, sum.Suite)
	}
	if a, ok := sum.Metrics["barge_in_reaction_ms"]; ok {
		mEvalBargeIn.Set(a.P95, sum.AgentID, sum.Suite)
	}
	mEvalUndecided.Add(float64(sum.Undecided), "sim")
	mEvalConvs.Add(float64(sum.Passed), "sim", strconv.FormatBool(true))
	mEvalConvs.Add(float64(sum.Conversations-sum.Passed-sum.Undecided), "sim", strconv.FormatBool(false))
}

// Eval metrics. Gauges carry agent and suite ids; series grow with the agents an install evaluates.
var (
	mEvalRuns = metricsReg.Counter("holdfast_eval_runs_total",
		"Eval runs that finished on this replica, by outcome (done, import, failed).", "outcome")
	mEvalConvs = metricsReg.Counter("holdfast_eval_conversations_total",
		"Scored conversations stored on this replica, by source (sim, prod) and whether they passed.", "source", "passed")
	mEvalUndecided = metricsReg.Counter("holdfast_eval_undecided_total",
		"Conversations whose rubric was undecided (never counted as a pass), by source.", "source")
	mEvalIngested = metricsReg.Counter("holdfast_eval_ingested_calls_total",
		"Production calls ingested on this replica, by vendor mapping.", "vendor")
	mEvalPassRate = metricsReg.Gauge("holdfast_eval_pass_rate",
		"Pass rate of the latest finished eval run, by agent and suite.", "agent", "suite")
	mEvalLatencyP95 = metricsReg.Gauge("holdfast_eval_latency_p95_ms",
		"95th percentile response latency of the latest eval run, by agent and suite.", "agent", "suite")
	mEvalBargeIn = metricsReg.Gauge("holdfast_eval_barge_in_reaction_ms",
		"95th percentile barge-in reaction of the latest eval run, by agent and suite.", "agent", "suite")
	mEvalDrift = metricsReg.Gauge("holdfast_eval_drift_psi",
		"Population stability index of a production metric (last 7 days against the 28 before) at its latest check.", "agent", "metric")
)

// runnerEvalRefuse records that the runner will not execute a leased eval (job signature, replay, local policy, bad
// target, or the eval failed to run): the run ends refused with the reason and is never leased again.
func (s *Server) runnerEvalRefuse(w http.ResponseWriter, r *http.Request) error {
	id, err := s.runnerAuth(r, "")
	if err != nil {
		return err
	}
	var in runnerapi.Refusal
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	reason := "refused by runner " + id.ClusterName + ": " + truncate(strings.TrimSpace(in.Reason), 500)
	runID := r.PathValue("id")
	return s.DB.InOrg(r.Context(), id.OrgID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(r.Context(), `UPDATE eval_runs SET status='refused', error=$4, finished_at=now(), lease_until=NULL
			WHERE id::text=$1 AND cluster_id=$2 AND status='leased' AND attempts=$3 AND lease_nonce = $5`,
			runID, id.ClusterID, in.Attempt, reason, in.Nonce)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 { // another lease, another cluster or org, or already finished
			return errf(http.StatusConflict, "refusal is not for the current lease of this eval run")
		}
		mEvalRuns.Inc("refused")
		if err := audit(r.Context(), tx, id.OrgID, "runner:"+id.ClusterName, "eval.run.refuse", "eval_run/"+runID, map[string]any{"reason": reason}); err != nil {
			return err
		}
		w.WriteHeader(http.StatusNoContent)
		return nil
	})
}
