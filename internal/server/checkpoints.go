package server

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/pkg/auditchain"
	"github.com/Karthik-099/holdfast/pkg/evidence"
)

// CheckpointAudit signs the audit chain head of every org whose last checkpoint is older than the interval and
// whose chain has grown since, stores it, and exports a copy to write-once storage (evidence.checkpoints.export).
func (s *Server) CheckpointAudit(ctx context.Context) (int, error) {
	every := s.Cfg.Evidence.Checkpoints.Every()
	if every == 0 {
		return 0, nil
	}
	type made struct {
		id   int64
		org  string
		seq  int64
		body []byte
	}
	var done []made
	err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		var got bool
		if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(727020)`).Scan(&got); err != nil || !got {
			return err // another replica is checkpointing
		}
		rows, _ := tx.Query(ctx, `SELECT o.id FROM orgs o
			WHERE NOT EXISTS (SELECT 1 FROM audit_checkpoints c WHERE c.org_id=o.id AND c.at > now() - $1::interval)
			  AND EXISTS (SELECT 1 FROM audit_log a WHERE a.org_id=o.id
			              AND a.id > coalesce((SELECT max(seq) FROM audit_checkpoints c WHERE c.org_id=o.id), 0))`, every.String())
		orgs, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		for _, org := range orgs {
			// the lock audit() takes: head and count are read at one point of the chain
			if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, "audit:"+org); err != nil {
				return err
			}
			cp := auditchain.Checkpoint{Type: auditchain.StatementType, OrgID: org, At: time.Now().UTC()}
			var head []byte
			if err := tx.QueryRow(ctx, `SELECT id, hash, (SELECT count(*) FROM audit_log WHERE org_id=$1)
				FROM audit_log WHERE org_id=$1 ORDER BY id DESC LIMIT 1`, org).Scan(&cp.Seq, &head, &cp.Entries); err != nil {
				return err
			}
			cp.HeadHash = hex.EncodeToString(head)
			body, _ := json.Marshal(cp)
			env, err := evidence.SignPayload(auditchain.CheckpointType, body, s.evidenceKey)
			if err != nil {
				return fmt.Errorf("sign checkpoint: %w", err)
			}
			envJSON, _ := json.Marshal(env)
			var id int64
			if err := tx.QueryRow(ctx, `INSERT INTO audit_checkpoints (org_id, seq, entries, head_hash, at, envelope) VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`,
				org, cp.Seq, cp.Entries, head, cp.At, envJSON).Scan(&id); err != nil {
				return err
			}
			done = append(done, made{id, org, cp.Seq, envJSON})
		}
		return nil
	})
	if err != nil || s.Cfg.Evidence.Checkpoints.Export == "" {
		return len(done), err
	}
	for _, m := range done { // network calls outside the transaction; a failed export is recorded and shown, not retried
		if on, err := s.featureOn(ctx, m.org, "evidence.checkpoint_export"); err != nil {
			return len(done), err
		} else if !on {
			continue // signed and kept in the database; only the external copy is switched off
		}
		name := fmt.Sprintf("%s/%020d-%d.json", m.org, m.seq, m.id)
		where, xerr := s.exportCheckpoint(ctx, name, m.body)
		msg := ""
		if xerr != nil {
			msg = xerr.Error()
			s.Log.Error("audit checkpoint export", "org", m.org, "err", xerr)
		}
		if err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE audit_checkpoints SET exported_to=$2, export_error=$3 WHERE id=$1`, m.id, where, msg)
			return err
		}); err != nil {
			return len(done), err
		}
	}
	return len(done), nil
}

type checkpointRow struct {
	ID          int64              `json:"id"`
	Seq         int64              `json:"seq"`
	Entries     int64              `json:"entries"`
	HeadHash    string             `json:"head_hash"`
	At          time.Time          `json:"at"`
	ExportedTo  string             `json:"exported_to"`
	ExportError string             `json:"export_error,omitempty"`
	Envelope    *evidence.Envelope `json:"envelope"`
}

// checkpointsIn reads the org's checkpoints, newest first (all of them when from and to are zero).
func checkpointsIn(ctx context.Context, tx pgx.Tx, from, to time.Time, limit int) ([]checkpointRow, error) {
	rows, err := tx.Query(ctx, `SELECT id, seq, entries, head_hash, at, exported_to, export_error, envelope FROM audit_checkpoints
		WHERE ($1::timestamptz IS NULL OR at >= $1) AND ($2::timestamptz IS NULL OR at < $2) ORDER BY id DESC LIMIT $3`, nullTime(from), nullTime(to), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []checkpointRow{}
	for rows.Next() {
		var c checkpointRow
		var h []byte
		if err := rows.Scan(&c.ID, &c.Seq, &c.Entries, &h, &c.At, &c.ExportedTo, &c.ExportError, &c.Envelope); err != nil {
			return nil, err
		}
		c.HeadHash = hex.EncodeToString(h)
		out = append(out, c)
	}
	return out, rows.Err()
}

// listCheckpoints is GET /api/v1/audit/checkpoints: signed chain heads, newest first, with the verifying key.
func (s *Server) listCheckpoints(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var cps []checkpointRow
	if err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) (err error) {
		cps, err = checkpointsIn(r.Context(), tx, time.Time{}, time.Time{}, 500)
		return err
	}); err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]any{"checkpoints": cps, "public_key": evidence.PublicKeyPEM(s.evidencePub()),
		"interval": s.Cfg.Evidence.Checkpoints.Every().String(), "export": exportKind(s.Cfg.Evidence.Checkpoints.Export)})
}

// exportAudit is GET /api/v1/audit/export?since=<id>&format=jsonl: the org's audit entries after an id, oldest
// first, one auditchain.Entry per line, 5000 per page; X-Next-Since names the next page's since.
func (s *Server) exportAudit(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if f := r.URL.Query().Get("format"); f != "" && f != "jsonl" {
		return errf(http.StatusBadRequest, "format must be jsonl")
	}
	since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	const page = 5000
	var entries []auditchain.Entry
	if err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) (err error) {
		if entries, err = auditEntries(r.Context(), tx, since, time.Time{}, time.Time{}, page); err != nil {
			return err
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "audit.export", "audit", map[string]any{"since": since, "entries": len(entries)})
	}); err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Cache-Control", "no-store")
	if len(entries) == page {
		w.Header().Set("X-Next-Since", strconv.FormatInt(entries[len(entries)-1].ID, 10))
	}
	enc := json.NewEncoder(w)
	for i := range entries {
		if err := enc.Encode(&entries[i]); err != nil {
			return nil // the client went away
		}
	}
	return nil
}

// auditEntries reads the org's entries after an id (inside [from, to) when set), oldest first.
func auditEntries(ctx context.Context, tx pgx.Tx, since int64, from, to time.Time, limit int) ([]auditchain.Entry, error) {
	rows, err := tx.Query(ctx, `SELECT id, org_id, at, actor, action, object, detail::text, coalesce(prev_hash, ''::bytea), hash FROM audit_log
		WHERE id > $1 AND ($2::timestamptz IS NULL OR at >= $2) AND ($3::timestamptz IS NULL OR at < $3) ORDER BY id LIMIT $4`,
		since, nullTime(from), nullTime(to), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []auditchain.Entry
	for rows.Next() {
		var e auditchain.Entry
		var detail string
		var prev, h []byte
		if err := rows.Scan(&e.ID, &e.OrgID, &e.At, &e.Actor, &e.Action, &e.Object, &detail, &prev, &h); err != nil {
			return nil, err
		}
		e.Detail, e.PrevHash, e.Hash = json.RawMessage(detail), hex.EncodeToString(prev), hex.EncodeToString(h)
		out = append(out, e)
	}
	return out, rows.Err()
}

func nullTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t
}
