package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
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
	_, err = tx.Exec(ctx, `INSERT INTO audit_log (org_id, at, actor, action, object, detail, prev_hash, hash) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		orgID, at, actor, action, object, d, prev, auditHash(prev, orgID, at, actor, action, object, d))
	return err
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
