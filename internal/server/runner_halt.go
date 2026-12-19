package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/runnerapi"
	"github.com/Karthik-099/holdfast/pkg/evidence"
)

// runnerHaltWatch is the runner's halt long-poll. It answers as soon as the cluster is under an active halt the
// runner has not acknowledged, a run or task it reported must stop, or a drill waits; otherwise after lease_wait.
// A runner whose token was revoked (level 2) gets 401 and cancels everything on its own.
func (s *Server) runnerHaltWatch(w http.ResponseWriter, r *http.Request) error {
	id, err := s.runnerAuth(r, "")
	if err != nil {
		return err
	}
	var in runnerapi.HaltWatch
	if r.ContentLength != 0 {
		if err := s.readJSON(r, &in); err != nil {
			return err
		}
	}
	if len(in.Runs) > 256 || len(in.Tasks) > 256 {
		return errf(http.StatusBadRequest, "too many runs or tasks")
	}
	deadline := time.Now().Add(s.Cfg.Runner.LeaseWait.D())
	for {
		st, err := s.haltState(r.Context(), id, &in)
		if err != nil {
			return err
		}
		if st.Halted || st.Drill != "" || len(st.CancelRuns) > 0 || len(st.CancelTasks) > 0 || time.Now().After(deadline) {
			return writeJSON(w, http.StatusOK, st)
		}
		// shortcut: polls Postgres each poll_interval like the lease; switch to LISTEN/NOTIFY past ~1k runners.
		select {
		case <-r.Context().Done():
			return nil
		case <-time.After(s.Cfg.Runner.PollInterval.D()):
		}
	}
}

func (s *Server) haltState(ctx context.Context, id *runnerIdentity, in *runnerapi.HaltWatch) (*runnerapi.HaltState, error) {
	st := &runnerapi.HaltState{}
	err := s.DB.InOrg(ctx, id.OrgID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT h.id::text, h.level, h.reason FROM halts h WHERE h.resumed_at IS NULL AND NOT h.drill
			AND (h.scope_kind = 'org' OR (h.scope_kind = 'cluster' AND h.scope_id = $1))
			AND (NOT EXISTS (SELECT 1 FROM halt_acks a WHERE a.halt_id = h.id AND a.cluster_id::text = $1) OR cardinality($2::text[]) + cardinality($3::text[]) > 0)
			ORDER BY h.halted_at LIMIT 1`, id.ClusterID, in.Runs, in.Tasks).Scan(&st.HaltID, &st.Level, &st.Reason)
		if err == nil {
			st.Halted = true
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		rows, _ := tx.Query(ctx, `SELECT id FROM runs WHERE cluster_id::text=$1 AND id = ANY($2) AND status <> 'running'`, id.ClusterID, in.Runs)
		if st.CancelRuns, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return err
		}
		rows, _ = tx.Query(ctx, `SELECT id::text FROM integration_tasks WHERE cluster_id::text=$1 AND id::text = ANY($2) AND status <> 'running'`, id.ClusterID, in.Tasks)
		if st.CancelTasks, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `SELECT h.id::text FROM halts h WHERE h.drill AND h.resumed_at IS NULL AND h.scope_kind='cluster' AND h.scope_id=$1
			AND NOT EXISTS (SELECT 1 FROM halt_acks a WHERE a.halt_id = h.id) ORDER BY h.halted_at LIMIT 1`, id.ClusterID).Scan(&st.Drill)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return st, err
}

// verifyRunnerSig checks a runner's ASN.1 ECDSA signature (base64) over SHA-256(payload) with the cluster key.
func verifyRunnerSig(pubPEM, payload, sig string) error {
	pub, err := evidence.ParsePublicKey([]byte(pubPEM))
	if err != nil {
		return errf(http.StatusUnauthorized, "cluster has no valid signing key; re-enroll the runner")
	}
	raw, err := base64.StdEncoding.DecodeString(sig)
	h := sha256.Sum256([]byte(payload))
	if err != nil || !ecdsa.VerifyASN1(pub, h[:], raw) {
		return errf(http.StatusBadRequest, "signature does not verify against this cluster's key")
	}
	return nil
}

// runnerHaltAck records a runner's signed acknowledgement. For a drill it completes the drill: the report is
// stored with the signed statement, and the drill halt resumes itself.
func (s *Server) runnerHaltAck(w http.ResponseWriter, r *http.Request) error {
	id, err := s.runnerAuth(r, "")
	if err != nil {
		return err
	}
	var in runnerapi.HaltAck
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	if err := verifyRunnerSig(id.PublicKey, in.Payload, in.Signature); err != nil {
		return err
	}
	var pl runnerapi.HaltAckPayload
	if err := json.Unmarshal([]byte(in.Payload), &pl); err != nil || pl.HaltID != in.HaltID || pl.ClusterID != id.ClusterID {
		return errf(http.StatusBadRequest, "payload is for a different halt or cluster")
	}
	err = s.DB.InOrg(r.Context(), id.OrgID, func(tx pgx.Tx) error {
		var drill bool
		var haltedAt time.Time
		err := tx.QueryRow(r.Context(), `SELECT drill, halted_at FROM halts WHERE id::text=$1
			AND (scope_kind='org' OR (scope_kind='cluster' AND scope_id=$2) OR (scope_kind='agent' AND scope_id IN (SELECT id::text FROM agents WHERE cluster_id::text=$2)))
			FOR UPDATE`, in.HaltID, id.ClusterID).Scan(&drill, &haltedAt)
		if err != nil {
			return err
		}
		detail, _ := json.Marshal(map[string]string{"payload": in.Payload, "signature": in.Signature, "key_id": keyIDFromPEM(id.PublicKey)})
		var ackedAt time.Time
		err = tx.QueryRow(r.Context(), `INSERT INTO halt_acks (halt_id, org_id, cluster_id, detail) VALUES ($1,$2,$3,$4)
			ON CONFLICT (halt_id, cluster_id) DO NOTHING RETURNING acked_at`, in.HaltID, id.OrgID, id.ClusterID, detail).Scan(&ackedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil // already acknowledged
		}
		if err != nil {
			return err
		}
		latency := ackedAt.Sub(haltedAt).Milliseconds()
		if !drill {
			return audit(r.Context(), tx, id.OrgID, "runner:"+id.ClusterName, "halt.ack", "halt/"+in.HaltID, map[string]any{"latency_ms": latency, "cancelled_runs": pl.CancelledRuns})
		}
		report, _ := json.Marshal(map[string]any{"halt_id": in.HaltID, "cluster_id": id.ClusterID, "cluster_name": id.ClusterName, "halted_at": haltedAt,
			"acked_at": ackedAt, "latency_ms": latency, "cancelled_runs": pl.CancelledRuns, "payload": in.Payload, "signature": in.Signature, "key_id": keyIDFromPEM(id.PublicKey)})
		if _, err := tx.Exec(r.Context(), `UPDATE halts SET report=$2, resumed_at=now(), resumed_by='drill', resume_approved_by='drill' WHERE id::text=$1`, in.HaltID, report); err != nil {
			return err
		}
		return audit(r.Context(), tx, id.OrgID, "runner:"+id.ClusterName, "halt.drill_complete", "halt/"+in.HaltID, map[string]any{"latency_ms": latency})
	})
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}
