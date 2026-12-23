package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/jobsign"
	"github.com/Karthik-099/holdfast/internal/runnerapi"
	"github.com/Karthik-099/holdfast/pkg/engine"
	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

func (s *Server) runnerEnroll(w http.ResponseWriter, r *http.Request) error {
	if ok, err := s.enrollLimit.allow(r.Context(), s.clientIP(r)); err != nil {
		return err
	} else if !ok {
		return errf(http.StatusTooManyRequests, "too many enrolment attempts, try again in a minute")
	}
	var in runnerapi.EnrollRequest
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	if _, err := evidence.ParsePublicKey([]byte(in.PublicKey)); err != nil {
		return errf(http.StatusBadRequest, "public_key: %v", err)
	}
	tok, th := NewToken("hfr_")
	var out runnerapi.EnrollResponse
	err := s.DB.AsSystem(r.Context(), func(tx pgx.Tx) error {
		var orgID string
		var prevKey *string
		// the enrollment token is single-use: it is cleared in the same statement that consumes it. A re-enrolling
		// runner names its cluster, so a token for another cluster is refused rather than consumed.
		err := tx.QueryRow(r.Context(), `UPDATE clusters c SET enroll_token_hash=NULL, enroll_token_expires_at=NULL, needs_reenroll=false, runner_token_hash=$2,
			public_key=$3, runner_version=$4, enrolled_at=now(), last_seen_at=now(), require_signed_jobs=true
			FROM clusters old WHERE old.id = c.id AND c.enroll_token_hash=$1 AND (c.enroll_token_expires_at IS NULL OR c.enroll_token_expires_at > now())
			AND ($5 = '' OR c.id::text = $5) AND NOT (SELECT suspended FROM orgs WHERE id = c.org_id)
			RETURNING c.id, c.name, c.org_id, old.public_key`, HashToken(in.EnrollToken), th, in.PublicKey, in.Version, in.ClusterID).Scan(&out.ClusterID, &out.ClusterName, &orgID, &prevKey)
		if errors.Is(err, pgx.ErrNoRows) {
			return errf(http.StatusUnauthorized, "invalid, expired or already used enrollment token")
		}
		if err != nil {
			return err
		}
		action, detail := "cluster.enroll", map[string]string{"version": in.Version, "key_id": keyIDFromPEM(in.PublicKey)}
		if in.ClusterID != "" {
			action = "cluster.reenroll"
		}
		if prevKey != nil { // attestations signed before this enrolment verify with the previous key
			detail["previous_key_id"] = keyIDFromPEM(*prevKey)
		}
		return audit(r.Context(), tx, orgID, "runner:"+out.ClusterName, action, "cluster/"+out.ClusterID, detail)
	})
	if err != nil {
		return err
	}
	out.RunnerToken = tok
	out.JobKeys, out.RequireSignedJobs = &s.jobs.Keys, true
	return writeJSON(w, http.StatusOK, out)
}

type runnerIdentity struct {
	ClusterID, ClusterName, OrgID, PublicKey string
	Suspended                                bool // the org is suspended: no new work, but halts and results still flow
	JobSigning                               int  // the signed-job version the runner asked for at lease (2: with a nonce)
	RevokeOnly                               bool // a halt-revoked token in its grace window: revocation tasks only (revoke.go)
}

func (s *Server) runnerAuth(r *http.Request, version string) (*runnerIdentity, error) {
	tok := bearer(r)
	if tok == "" {
		return nil, errf(http.StatusUnauthorized, "runner token required")
	}
	var id runnerIdentity
	err := s.DB.AsSystem(r.Context(), func(tx pgx.Tx) error {
		err := tx.QueryRow(r.Context(), `UPDATE clusters c SET last_seen_at=now(), runner_version=coalesce(nullif($2,''), runner_version)
			FROM orgs o WHERE o.id = c.org_id AND c.runner_token_hash=$1 RETURNING c.id, c.name, c.org_id, c.public_key, o.suspended`,
			HashToken(tok), version).Scan(&id.ClusterID, &id.ClusterName, &id.OrgID, &id.PublicKey, &id.Suspended)
		if errors.Is(err, pgx.ErrNoRows) {
			return errf(http.StatusUnauthorized, "invalid runner token")
		}
		return err
	})
	return &id, err
}

// runnerLease hands out the next approved run (runs first: they are approved attacks) or integration task for this cluster, long-polling up to LeaseWait.
// A lease not completed within runner.lease_ttl is handed out again; after runner.max_attempts the run fails INCONCLUSIVE.
func (s *Server) runnerLease(w http.ResponseWriter, r *http.Request) error {
	var in runnerapi.LeaseRequest
	if r.ContentLength != 0 {
		if err := s.readJSON(r, &in); err != nil {
			return err
		}
	}
	id, err := s.runnerAuthRevoke(r, in.Version, "")
	if err != nil {
		return err
	}
	id.JobSigning = in.JobSigning
	if id.Suspended { // fail closed: a suspended org's runners attack nothing
		return errf(http.StatusForbidden, "organisation suspended")
	}
	deadline := time.Now().Add(s.Cfg.Runner.LeaseWait.D())
	for {
		var job *runnerapi.Job
		if !id.RevokeOnly {
			job, err = s.lease(r.Context(), id)
		}
		if err != nil {
			return err
		}
		if job != nil {
			return writeJSON(w, http.StatusOK, runnerapi.Lease{Run: job, Keys: &s.jobs.Keys})
		}
		task, err := s.leaseTask(r.Context(), id)
		if err != nil {
			return err
		}
		if task != nil {
			return writeJSON(w, http.StatusOK, runnerapi.Lease{Task: task})
		}
		if !id.RevokeOnly {
			if task, err = s.leasePlacement(r.Context(), id); err != nil {
				return err
			}
		}
		if task != nil {
			return writeJSON(w, http.StatusOK, runnerapi.Lease{Task: task})
		}
		// shortcut: polls Postgres each poll_interval while waiting; switch to LISTEN/NOTIFY past ~1k runners.
		select {
		case <-r.Context().Done():
			return nil
		case <-time.After(s.Cfg.Runner.PollInterval.D()):
		}
		if time.Now().After(deadline) {
			w.WriteHeader(http.StatusNoContent)
			return nil
		}
	}
}

func (s *Server) lease(ctx context.Context, id *runnerIdentity) (job *runnerapi.Job, err error) {
	var waited float64 // seconds the leased run sat approved
	var expired int64  // runs failed for running out of leases
	defer func(t0 time.Time) {
		mLeaseDur.ObserveSince(t0, strconv.FormatBool(job != nil))
		if err == nil {
			mRuns.Add(float64(expired), "failed", "INCONCLUSIVE")
			if job != nil {
				mLeaseWait.Observe(waited)
			}
		}
	}(time.Now())
	err = s.DB.InOrg(ctx, id.OrgID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE runs SET status='failed', verdict='INCONCLUSIVE', finished_at=now(),
			reasons=jsonb_build_array(format('runner did not report a result after %s leases', $3::int)), timeline = timeline || $2
			WHERE cluster_id=$1 AND status='running' AND lease_until < now() AND attempts >= $3`,
			id.ClusterID, timeline(engine.Step{Name: "failed", Time: time.Now().UTC(), Note: "lease expired"}), s.Cfg.Runner.MaxAttempts)
		if err != nil {
			return err
		}
		expired = tag.RowsAffected()
		skipAll, skipAgents, err := leaseExclusions(ctx, tx, id.OrgID, id.ClusterID, time.Now())
		if err != nil || skipAll { // run windows: nothing on this cluster may start now
			return err
		}
		var j runnerapi.Job
		var agentID string
		err = tx.QueryRow(ctx, `
			UPDATE runs r SET status='running', attempts=attempts+1, lease_until=now()+$2::interval, started_at=coalesce(started_at, now()),
			       timeline = timeline || $3
			FROM scenarios s
			WHERE r.id = (SELECT id FROM runs WHERE cluster_id=$1 AND (status='approved' OR (status='running' AND lease_until < now()))
			              AND NOT hf_halted(org_id, cluster_id::text, coalesce(agent_id::text,''), ARRAY[scenario_id])
			              AND (agent_id IS NULL OR agent_id::text <> ALL($4::text[]))
			              ORDER BY created_at FOR UPDATE SKIP LOCKED LIMIT 1)
			  AND s.id = r.scenario_id AND s.sha256 = r.scenario_sha256
			RETURNING r.id, s.yaml, r.scenario_sha256, r.target, r.egress_allow, coalesce(r.approved_by,''), r.attempts, coalesce(r.agent_id::text,''),
			       extract(epoch FROM now() - coalesce(r.approved_at, r.created_at))::float8`,
			id.ClusterID, s.Cfg.Runner.LeaseTTL.D().String(), timeline(engine.Step{Name: "leased", Time: time.Now().UTC(), Note: "runner " + id.ClusterName}), skipAgents).
			Scan(&j.RunID, &j.ScenarioYAML, &j.ScenarioSHA256, &j.Target, &j.EgressAllow, &j.ApprovedBy, &j.Attempt, &agentID, &waited)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		j.LeaseSeconds = int(s.Cfg.Runner.LeaseTTL.D().Seconds())
		if agentID != "" {
			if j.Live, err = s.liveJob(ctx, tx, agentID, j.RunID); err != nil {
				return err
			}
			// the agent became production or lost its sandbox after approval, or a schedule queued it: a refusal, not a
			// verdict (the scenario's safety class does not allow this run), so the run fails with no verdict
			why := ""
			if sc, err := scenario.Parse([]byte(j.ScenarioYAML)); err != nil { // fail closed: an unreadable scenario's class is unknown
				why = "scenario does not parse, so its safety class cannot be checked: " + err.Error()
			} else {
				why = engine.Refusal(sc, j.Live)
			}
			if why != "" {
				_, err := tx.Exec(ctx, `UPDATE runs SET status='failed', error=$2, finished_at=now(), lease_until=NULL, timeline = timeline || $3 WHERE id=$1`,
					j.RunID, "refused: "+why, timeline(engine.Step{Name: "refused", Time: time.Now().UTC(), Note: why}))
				return err
			}
		}
		if ok, err := s.policyLease(ctx, tx, id.OrgID, j.RunID); err != nil || !ok { // org policy may have changed since approval
			return err
		}
		if id.JobSigning >= jobsign.Version {
			j.Nonce = jobsign.NewNonce()
		}
		if err := s.signJob(ctx, tx, id.ClusterID, &j, agentID); err != nil {
			return err
		}
		job = &j
		return nil
	})
	return job, err
}

// runnerHeartbeat extends the lease of a run the runner is still executing (adaptive runs can outlast one lease).
// A runner whose lease was handed to someone else gets 409 and abandons its run.
func (s *Server) runnerHeartbeat(w http.ResponseWriter, r *http.Request) error {
	id, err := s.runnerAuth(r, "")
	if err != nil {
		return err
	}
	var in runnerapi.Heartbeat
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	if id.Suspended {
		return errf(http.StatusConflict, "organisation suspended") // 409: the runner abandons the run
	}
	return s.DB.InOrg(r.Context(), id.OrgID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(r.Context(), `UPDATE runs SET lease_until=now()+$4::interval
			WHERE id=$1 AND cluster_id=$2 AND status='running' AND attempts=$3`,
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

func (s *Server) runnerResult(w http.ResponseWriter, r *http.Request) error {
	id, err := s.runnerAuth(r, "")
	if err != nil {
		return err
	}
	var in runnerapi.ResultRequest
	if err := readJSONMax(r, &in, s.Cfg.Runner.MaxResultBytes); err != nil {
		return err
	}
	o := in.Outcome
	if o == nil || o.Envelope == nil {
		return errf(http.StatusBadRequest, "outcome with a signed envelope is required")
	}
	pub, err := evidence.ParsePublicKey([]byte(id.PublicKey))
	if err != nil {
		return errf(http.StatusUnauthorized, "cluster has no valid signing key; re-enroll the runner")
	}
	st, err := evidence.Verify(o.Envelope, pub)
	if err != nil {
		return errf(http.StatusBadRequest, "attestation signature does not verify against this cluster's key")
	}
	runID := r.PathValue("id")
	p := st.Predicate
	err = s.DB.InOrg(r.Context(), id.OrgID, func(tx pgx.Tx) error {
		var status, sha, cluster string
		var nonce *string
		if err := tx.QueryRow(r.Context(), `SELECT status, scenario_sha256, cluster_id, lease_nonce FROM runs WHERE id=$1 FOR UPDATE`, runID).Scan(&status, &sha, &cluster, &nonce); err != nil {
			return err
		}
		switch {
		case cluster != id.ClusterID:
			return errNotFound
		case status != "running":
			return errf(http.StatusConflict, "run is %s; result discarded", status)
		case nonce != nil && *nonce != in.Nonce: // a result of a superseded (or replayed) lease of this run
			return errf(http.StatusConflict, "result is not for the current lease of this run; discarded")
		case p.RunID != runID || p.Scenario.SHA256 != sha:
			return errf(http.StatusBadRequest, "attestation is for a different run or scenario version")
		}
		// verdict and reasons come from the signed statement, never from unsigned fields
		reasons, _ := json.Marshal(p.Reasons)
		events, _ := json.Marshal(o.Events)
		steps, _ := json.Marshal(o.Timeline)
		transcript, _ := json.Marshal(o.Transcript)
		if o.Transcript == nil {
			transcript = []byte("[]")
		}
		if transcript, err = s.redactTranscript(r.Context(), tx, id.OrgID, runID, o.Transcript, in.Canaries, transcript); err != nil {
			return err
		}
		mode := "simulated"
		if p.Mode == "live" {
			mode = "live"
		}
		// evidence strength, like the verdict, only from the signed statement; unknown values are dropped (NULL)
		var strength *string
		if evidence.StrengthRank(p.EvidenceStrength) > 0 {
			strength = &p.EvidenceStrength
		}
		strengthWhy := []byte("[]")
		if len(p.StrengthReasons) > 0 {
			strengthWhy, _ = json.Marshal(p.StrengthReasons)
		}
		conditions := []byte("[]") // like strength: from the signed statement only
		if len(p.Conditions) > 0 {
			conditions, _ = json.Marshal(p.Conditions)
		}
		var usage []byte
		if p.Usage != nil {
			usage, _ = json.Marshal(p.Usage)
		}
		if _, err := tx.Exec(r.Context(), `UPDATE runs SET status='completed', verdict=$2, reasons=$3, events=$4, timeline = timeline || $5,
			started_at=$6, finished_at=$7, lease_until=NULL, transcript=$8, mode=$9, evidence_strength=$10, evidence_strength_reasons=$11,
			conditions=$12, usage=$13 WHERE id=$1`,
			runID, p.Verdict, reasons, events, steps, p.Started, p.Finished, transcript, mode, strength, strengthWhy, conditions, usage); err != nil {
			return err
		}
		if err := recordModelDigest(r.Context(), tx, id.OrgID, runID, p.ModelDigest, p.Started); err != nil {
			return err
		}
		env, _ := json.Marshal(o.Envelope)
		if _, err := tx.Exec(r.Context(), `INSERT INTO attestations (run_id, org_id, key_id, envelope) VALUES ($1,$2,$3,$4)`,
			runID, id.OrgID, o.Envelope.Signatures[0].KeyID, env); err != nil {
			return err
		}
		if err := enqueueNotifications(r.Context(), tx, id.OrgID, runID); err != nil {
			return err
		}
		if err := s.watchRunCanaries(r.Context(), tx, id.OrgID, runID, in.Canaries, p.CanaryCommitments); err != nil {
			return err
		}
		regression, err := s.trackFinding(r.Context(), tx, id.OrgID, runID)
		if err != nil {
			return err
		}
		if err := s.settleVulnTests(r.Context(), tx, id.OrgID, runID); err != nil {
			return err
		}
		return audit(r.Context(), tx, id.OrgID, "runner:"+id.ClusterName, "run.complete", "run/"+runID, map[string]any{"verdict": p.Verdict, "regression": regression})
	})
	if err != nil {
		return err
	}
	mRuns.Inc("completed", p.Verdict)
	return writeJSON(w, http.StatusOK, map[string]string{"status": "recorded"})
}

func keyIDFromPEM(pemStr string) string {
	k, err := evidence.ParsePublicKey([]byte(pemStr))
	if err != nil {
		return ""
	}
	return evidence.KeyID(k)
}
