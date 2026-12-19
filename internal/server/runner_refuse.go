package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/config"
	"github.com/Karthik-099/holdfast/internal/jobsign"
	"github.com/Karthik-099/holdfast/internal/runnerapi"
	"github.com/Karthik-099/holdfast/pkg/engine"
)

// newJobSigner loads the job-signing key. Without runner.job_signing_key it is derived from secrets.encryption_key,
// so every replica and restart signs with the same key; with neither, a per-process key (dev only: pinned runners
// refuse jobs after a restart).
func newJobSigner(cfg *config.Server, log *slog.Logger) (*jobsign.Signer, error) {
	var cur ed25519.PrivateKey
	switch {
	case cfg.Runner.JobSigningKey != "":
		k, err := jobsign.ParsePrivateKey(cfg.Runner.JobSigningKey)
		if err != nil {
			return nil, fmt.Errorf("runner.job_signing_key: %w", err)
		}
		cur = k
	case cfg.Secrets.EncryptionKey != "":
		seed := sha256.Sum256([]byte("holdfast job signing v1\x00" + cfg.Secrets.EncryptionKey))
		cur = ed25519.NewKeyFromSeed(seed[:])
	default:
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		cur = k
		log.Warn("no runner.job_signing_key or secrets.encryption_key: job-signing key is per process; runners will refuse jobs after a restart")
	}
	var prev []ed25519.PrivateKey
	if cfg.Runner.JobSigningPreviousKey != "" {
		k, err := jobsign.ParsePrivateKey(cfg.Runner.JobSigningPreviousKey)
		if err != nil {
			return nil, fmt.Errorf("runner.job_signing_previous_key: %w", err)
		}
		prev = append(prev, k)
	}
	return jobsign.NewSigner(cur, prev...), nil
}

// signJob signs a leased run over everything the runner will execute, including who approved it.
func (s *Server) signJob(ctx context.Context, tx pgx.Tx, clusterID string, j *runnerapi.Job, agentID string) error {
	var scenarioID, approvedBy string
	var changeRef *string
	var required int
	var approvers []string
	if err := tx.QueryRow(ctx, `SELECT r.scenario_id, coalesce(r.approved_by,''), r.change_ref, r.required_approvals,
		coalesce((SELECT array_agg(approver ORDER BY approver) FROM run_approvals WHERE run_id = r.id), '{}')
		FROM runs r WHERE r.id=$1`, j.RunID).Scan(&scenarioID, &approvedBy, &changeRef, &required, &approvers); err != nil {
		return err
	}
	if len(approvers) == 0 && approvedBy != "" {
		approvers = []string{scheduleApprover(approvedBy)}
	}
	j.AgentID = agentID
	now := time.Now().UTC()
	j.Signed = s.jobs.Sign(&jobsign.Payload{RunID: j.RunID, ClusterID: clusterID, ScenarioID: scenarioID, ScenarioSHA256: j.ScenarioSHA256,
		AgentID: agentID, Target: j.Target, EgressAllow: j.EgressAllow, LiveSHA256: jobsign.LiveDigest(j.Live), Approvers: approvers,
		RequiredApprovals: required, ChangeRef: deref(changeRef, ""), Attempt: j.Attempt, IssuedAt: now, ExpiresAt: now.Add(s.Cfg.Runner.LeaseTTL.D()),
		Nonce: j.Nonce})
	_, err := tx.Exec(ctx, `UPDATE runs SET lease_nonce=nullif($2,'') WHERE id=$1`, j.RunID, j.Nonce)
	return err
}

// scheduleApprover names the person behind a scheduled run's "schedule:NAME (pre-approved by X)".
func scheduleApprover(approvedBy string) string {
	const marker = "(pre-approved by "
	if i := strings.LastIndex(approvedBy, marker); strings.HasPrefix(approvedBy, "schedule:") && i >= 0 && strings.HasSuffix(approvedBy, ")") {
		return approvedBy[i+len(marker) : len(approvedBy)-1]
	}
	return approvedBy
}

// runnerRefuse records that a runner refused a leased run (bad signature, its local policy, tampered scenario):
// the run fails INCONCLUSIVE with the runner's reason instead of waiting out its lease.
func (s *Server) runnerRefuse(w http.ResponseWriter, r *http.Request) error {
	id, err := s.runnerAuth(r, "")
	if err != nil {
		return err
	}
	var in runnerapi.Refusal
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	reason := "refused by runner: " + truncate(strings.TrimSpace(in.Reason), 500)
	runID := r.PathValue("id")
	return s.DB.InOrg(r.Context(), id.OrgID, func(tx pgx.Tx) error {
		reasons, _ := json.Marshal([]string{reason})
		tag, err := tx.Exec(r.Context(), `UPDATE runs SET status='failed', verdict='INCONCLUSIVE', finished_at=now(), lease_until=NULL, reasons=$4,
			timeline = timeline || $5 WHERE id=$1 AND cluster_id=$2 AND status='running' AND attempts=$3
			AND (lease_nonce IS NULL OR lease_nonce = $6)`,
			runID, id.ClusterID, in.Attempt, reasons, timeline(engine.Step{Name: "refused", Time: time.Now().UTC(), Note: reason + " (runner " + id.ClusterName + ")"}), in.Nonce)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			if in.Nonce == "" {
				return errf(http.StatusConflict, "run is not leased to this runner at that attempt")
			}
			// a refusal of a superseded lease (e.g. a replayed job): the current lease runs on, but the attempt is recorded
			if err := audit(r.Context(), tx, id.OrgID, "runner:"+id.ClusterName, "run.refused_stale", "run/"+runID,
				map[string]any{"reason": reason, "attempt": in.Attempt}); err != nil {
				return err
			}
			return writeJSON(w, http.StatusConflict, map[string]string{"error": "run is not leased to this runner at that attempt"})
		}
		if err := audit(r.Context(), tx, id.OrgID, "runner:"+id.ClusterName, "run.refused", "run/"+runID, map[string]string{"reason": reason}); err != nil {
			return err
		}
		w.WriteHeader(http.StatusNoContent)
		return nil
	})
}
