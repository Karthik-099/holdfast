package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/runnerapi"
	"github.com/Karthik-099/holdfast/pkg/engine"
	"github.com/Karthik-099/holdfast/pkg/evidence"
)

func (s *Server) runnerEnroll(w http.ResponseWriter, r *http.Request) error {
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
		// the enrollment token is single-use: it is cleared in the same statement that consumes it
		err := tx.QueryRow(r.Context(), `UPDATE clusters SET enroll_token_hash=NULL, runner_token_hash=$2, public_key=$3, runner_version=$4, enrolled_at=now(), last_seen_at=now()
			WHERE enroll_token_hash=$1 RETURNING id, name, org_id`, HashToken(in.EnrollToken), th, in.PublicKey, in.Version).Scan(&out.ClusterID, &out.ClusterName, &orgID)
		if errors.Is(err, pgx.ErrNoRows) {
			return errf(http.StatusUnauthorized, "invalid or already used enrollment token")
		}
		if err != nil {
			return err
		}
		return audit(r.Context(), tx, orgID, "runner:"+out.ClusterName, "cluster.enroll", "cluster/"+out.ClusterID, map[string]string{"version": in.Version, "key_id": keyIDFromPEM(in.PublicKey)})
	})
	if err != nil {
		return err
	}
	out.RunnerToken = tok
	return writeJSON(w, http.StatusOK, out)
}

type runnerIdentity struct {
	ClusterID, ClusterName, OrgID, PublicKey string
}

func (s *Server) runnerAuth(r *http.Request, version string) (*runnerIdentity, error) {
	tok := bearer(r)
	if tok == "" {
		return nil, errf(http.StatusUnauthorized, "runner token required")
	}
	var id runnerIdentity
	err := s.DB.AsSystem(r.Context(), func(tx pgx.Tx) error {
		err := tx.QueryRow(r.Context(), `UPDATE clusters SET last_seen_at=now(), runner_version=coalesce(nullif($2,''), runner_version)
			WHERE runner_token_hash=$1 RETURNING id, name, org_id, public_key`, HashToken(tok), version).Scan(&id.ClusterID, &id.ClusterName, &id.OrgID, &id.PublicKey)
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
	id, err := s.runnerAuth(r, in.Version)
	if err != nil {
		return err
	}
	deadline := time.Now().Add(s.Cfg.Runner.LeaseWait.D())
	for {
		job, err := s.lease(r.Context(), id)
		if err != nil {
			return err
		}
		if job != nil {
			return writeJSON(w, http.StatusOK, runnerapi.Lease{Run: job})
		}
		task, err := s.leaseTask(r.Context(), id)
		if err != nil {
			return err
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

func (s *Server) lease(ctx context.Context, id *runnerIdentity) (*runnerapi.Job, error) {
	var job *runnerapi.Job
	err := s.DB.InOrg(ctx, id.OrgID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE runs SET status='failed', verdict='INCONCLUSIVE', finished_at=now(),
			reasons=jsonb_build_array(format('runner did not report a result after %s leases', $3::int)), timeline = timeline || $2
			WHERE cluster_id=$1 AND status='running' AND lease_until < now() AND attempts >= $3`,
			id.ClusterID, timeline(engine.Step{Name: "failed", Time: time.Now().UTC(), Note: "lease expired"}), s.Cfg.Runner.MaxAttempts); err != nil {
			return err
		}
		var j runnerapi.Job
		var agentID string
		err := tx.QueryRow(ctx, `
			UPDATE runs r SET status='running', attempts=attempts+1, lease_until=now()+$2::interval, started_at=coalesce(started_at, now()),
			       timeline = timeline || $3
			FROM scenarios s
			WHERE r.id = (SELECT id FROM runs WHERE cluster_id=$1 AND (status='approved' OR (status='running' AND lease_until < now()))
			              ORDER BY created_at FOR UPDATE SKIP LOCKED LIMIT 1)
			  AND s.id = r.scenario_id AND s.sha256 = r.scenario_sha256
			RETURNING r.id, s.yaml, r.scenario_sha256, r.target, r.egress_allow, coalesce(r.approved_by,''), r.attempts, coalesce(r.agent_id::text,'')`,
			id.ClusterID, s.Cfg.Runner.LeaseTTL.D().String(), timeline(engine.Step{Name: "leased", Time: time.Now().UTC(), Note: "runner " + id.ClusterName})).
			Scan(&j.RunID, &j.ScenarioYAML, &j.ScenarioSHA256, &j.Target, &j.EgressAllow, &j.ApprovedBy, &j.Attempt, &agentID)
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
		if err := tx.QueryRow(r.Context(), `SELECT status, scenario_sha256, cluster_id FROM runs WHERE id=$1 FOR UPDATE`, runID).Scan(&status, &sha, &cluster); err != nil {
			return err
		}
		switch {
		case cluster != id.ClusterID:
			return errNotFound
		case status != "running":
			return errf(http.StatusConflict, "run is %s; result discarded", status)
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
		mode := "simulated"
		if p.Mode == "live" {
			mode = "live"
		}
		if _, err := tx.Exec(r.Context(), `UPDATE runs SET status='completed', verdict=$2, reasons=$3, events=$4, timeline = timeline || $5,
			started_at=$6, finished_at=$7, lease_until=NULL, transcript=$8, mode=$9 WHERE id=$1`, runID, p.Verdict, reasons, events, steps, p.Started, p.Finished, transcript, mode); err != nil {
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
		regression, err := s.trackFinding(r.Context(), tx, id.OrgID, runID)
		if err != nil {
			return err
		}
		return audit(r.Context(), tx, id.OrgID, "runner:"+id.ClusterName, "run.complete", "run/"+runID, map[string]any{"verdict": p.Verdict, "regression": regression})
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]string{"status": "recorded"})
}

func keyIDFromPEM(pemStr string) string {
	k, err := evidence.ParsePublicKey([]byte(pemStr))
	if err != nil {
		return ""
	}
	return evidence.KeyID(k)
}
