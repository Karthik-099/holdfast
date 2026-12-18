package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
)

// audit appends a hash-chained entry in the caller's transaction, so the log commits with the action it records.
func audit(ctx context.Context, tx pgx.Tx, orgID, actor, action, object string, detail any) error {
	if detail == nil {
		detail = map[string]any{}
	}
	d, err := json.Marshal(detail)
	if err != nil {
		return err
	}
	// canonicalise (sorted keys) so the hash can be recomputed from the stored jsonb, which reorders keys
	var v any
	if err := json.Unmarshal(d, &v); err != nil {
		return err
	}
	if d, err = json.Marshal(v); err != nil {
		return err
	}
	// serialise appends per org so two writers never chain onto the same previous hash
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, "audit:"+orgID); err != nil {
		return err
	}
	var prev []byte
	err = tx.QueryRow(ctx, `SELECT hash FROM audit_log WHERE org_id=$1 ORDER BY id DESC LIMIT 1`, orgID).Scan(&prev)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	at := time.Now().UTC().Truncate(time.Microsecond) // Postgres precision, so the hash can be recomputed from the row
	h := auditHash(prev, orgID, at, actor, action, object, d)
	if _, err = tx.Exec(ctx, `INSERT INTO audit_log (org_id, at, actor, action, object, detail, prev_hash, hash) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		orgID, at, actor, action, object, d, prev, h); err != nil {
		return err
	}
	// SIEM connectors receive the audit trail too (unless a connector opts out)
	return emitEvent(ctx, tx, orgID, &Event{Type: evAudit, Summary: actor + " " + action + " " + object, Actor: actor,
		Data: map[string]any{"action": action, "object": object, "detail": v, "hash": hex.EncodeToString(h)}})
}

func auditHash(prev []byte, orgID string, at time.Time, actor, action, object string, detail []byte) []byte {
	h := sha256.New()
	h.Write(prev)
	for _, s := range []string{orgID, at.UTC().Format(time.RFC3339Nano), actor, action, object} {
		h.Write([]byte(s))
		h.Write([]byte{0})
	}
	h.Write(detail)
	return h.Sum(nil)
}

// auditCanon re-serialises a stored jsonb detail the way audit() did before hashing (sorted keys).
func auditCanon(raw []byte) ([]byte, error) {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, err
	}
	return json.Marshal(v)
}

type auditBreak struct {
	ID     int64  `json:"id"`
	Reason string `json:"reason"`
}

// verifyAuditChain recomputes the org's hash chain from the first entry and reports the first entry that does
// not match: edited, inserted or deleted rows all break it.
func verifyAuditChain(ctx context.Context, tx pgx.Tx, orgID string) (int, *auditBreak, error) {
	rows, err := tx.Query(ctx, `SELECT id, at, actor, action, object, detail::text, prev_hash, hash FROM audit_log WHERE org_id=$1 ORDER BY id`, orgID)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	var prev []byte
	n := 0
	for rows.Next() {
		var id int64
		var at time.Time
		var actor, action, object, detail string
		var p, h []byte
		if err := rows.Scan(&id, &at, &actor, &action, &object, &detail, &p, &h); err != nil {
			return n, nil, err
		}
		n++
		if !bytes.Equal(p, prev) {
			return n, &auditBreak{id, "prev_hash does not match the previous entry (an entry was removed or inserted)"}, nil
		}
		d, err := auditCanon([]byte(detail))
		if err != nil {
			return n, &auditBreak{id, "detail is not valid JSON"}, nil
		}
		if want := auditHash(prev, orgID, at, actor, action, object, d); !bytes.Equal(want, h) {
			return n, &auditBreak{id, "hash does not match the entry's contents (the entry was modified)"}, nil
		}
		prev = h
	}
	return n, nil, rows.Err()
}

// verifyAudit is GET /api/v1/audit/verify: proof for an auditor that the log has not been tampered with.
func (s *Server) verifyAudit(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var n int
	var brk *auditBreak
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		// same lock as audit(): no entry is appended half-way through the walk
		if _, err := tx.Exec(r.Context(), `SELECT pg_advisory_xact_lock(hashtext($1))`, "audit:"+p.OrgID); err != nil {
			return err
		}
		var err error
		if n, brk, err = verifyAuditChain(r.Context(), tx, p.OrgID); err != nil {
			return err
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "audit.verify", "audit", map[string]any{"entries": n, "intact": brk == nil})
	})
	if err != nil {
		return err
	}
	out := map[string]any{"intact": brk == nil, "entries": n}
	if brk != nil {
		out["first_break"] = brk
	}
	return writeJSON(w, http.StatusOK, out)
}
