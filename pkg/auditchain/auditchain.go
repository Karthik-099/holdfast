// Package auditchain recomputes Holdfast's hash-chained audit log and checks it against signed checkpoints, so
// an exported log can be verified offline. A chain that verifies on its own proves no row was changed by the
// application; checkpoints signed earlier (and kept in write-once storage) also catch a database superuser who
// rewrote rows and recomputed every hash after them.
package auditchain

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/Karthik-099/holdfast/pkg/evidence"
)

// CheckpointType is the DSSE payload type of a signed checkpoint.
const CheckpointType = "application/vnd.holdfast.audit-checkpoint+json"

// Entry is one audit log row as GET /api/v1/audit/export writes it (one JSON object per line).
type Entry struct {
	ID       int64           `json:"id"`
	OrgID    string          `json:"org_id"`
	At       time.Time       `json:"at"`
	Actor    string          `json:"actor"`
	Action   string          `json:"action"`
	Object   string          `json:"object"`
	Detail   json.RawMessage `json:"detail"`
	PrevHash string          `json:"prev_hash"` // hex
	Hash     string          `json:"hash"`      // hex
}

// Checkpoint is the signed statement: the org's chain head at a time.
type Checkpoint struct {
	Type     string    `json:"_type"` // holdfast.dev/audit-checkpoint/v1
	OrgID    string    `json:"org_id"`
	Seq      int64     `json:"seq"`     // id of the head entry
	Entries  int64     `json:"entries"` // entries up to and including the head
	HeadHash string    `json:"head_hash"`
	At       time.Time `json:"at"`
}

// StatementType names the checkpoint schema.
const StatementType = "holdfast.dev/audit-checkpoint/v1"

// Hash is the chain hash of one entry; it must match internal/server's audit().
func Hash(prev []byte, orgID string, at time.Time, actor, action, object string, detail []byte) []byte {
	h := sha256.New()
	h.Write(prev)
	for _, s := range []string{orgID, at.UTC().Format(time.RFC3339Nano), actor, action, object} {
		h.Write([]byte(s))
		h.Write([]byte{0})
	}
	h.Write(detail)
	return h.Sum(nil)
}

// Canon re-serialises a detail with sorted keys, as audit() hashed it.
func Canon(raw []byte) ([]byte, error) {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, err
	}
	return json.Marshal(v)
}

// Open verifies a checkpoint envelope and returns the statement.
func Open(env *evidence.Envelope, pub *ecdsa.PublicKey) (*Checkpoint, error) {
	body, err := evidence.VerifyPayload(env, CheckpointType, pub)
	if err != nil {
		return nil, err
	}
	var cp Checkpoint
	if err := json.Unmarshal(body, &cp); err != nil {
		return nil, err
	}
	if cp.Type != StatementType {
		return nil, fmt.Errorf("statement type %q is not %s", cp.Type, StatementType)
	}
	return &cp, nil
}

// Result is what Verify found.
type Result struct {
	Entries     int    `json:"entries"`
	Checkpoints int    `json:"checkpoints"`
	Intact      bool   `json:"intact"`
	BreakID     int64  `json:"break_id,omitempty"`
	Reason      string `json:"reason,omitempty"`
}

// Verify recomputes the chain of one org's entries (in id order, from the first entry) and checks every
// checkpoint of that org against it: the head entry must still exist, at the same position, with the same hash.
func Verify(entries []Entry, cps []*Checkpoint) Result {
	r := Result{Entries: len(entries), Checkpoints: len(cps), Intact: true}
	fail := func(id int64, why string) Result {
		r.Intact, r.BreakID, r.Reason = false, id, why
		return r
	}
	type pos struct {
		n    int64
		hash string
	}
	seen := map[int64]pos{}
	var prev []byte
	org := ""
	for i, e := range entries {
		if i == 0 {
			org = e.OrgID
		}
		if e.OrgID != org {
			return fail(e.ID, "entries of more than one org")
		}
		if i > 0 && e.ID <= entries[i-1].ID {
			return fail(e.ID, "entries out of order")
		}
		p, err := hex.DecodeString(e.PrevHash)
		if err != nil || !bytes.Equal(p, prev) {
			return fail(e.ID, "prev_hash does not match the previous entry (an entry was removed or inserted)")
		}
		d, err := Canon(e.Detail)
		if err != nil {
			return fail(e.ID, "detail is not valid JSON")
		}
		h := Hash(prev, e.OrgID, e.At, e.Actor, e.Action, e.Object, d)
		if hex.EncodeToString(h) != e.Hash {
			return fail(e.ID, "hash does not match the entry's contents (the entry was modified)")
		}
		seen[e.ID] = pos{int64(i + 1), e.Hash}
		prev = h
	}
	for _, cp := range cps {
		if org != "" && cp.OrgID != org {
			continue // another org's checkpoint
		}
		got, ok := seen[cp.Seq]
		switch {
		case !ok:
			return fail(cp.Seq, fmt.Sprintf("checkpoint of %s names entry %d, which is not in the log (entries were removed)", cp.At.Format(time.RFC3339), cp.Seq))
		case got.hash != cp.HeadHash:
			return fail(cp.Seq, fmt.Sprintf("entry %d no longer has the hash signed at %s (the log was rewritten)", cp.Seq, cp.At.Format(time.RFC3339)))
		case got.n != cp.Entries:
			return fail(cp.Seq, fmt.Sprintf("entry %d is at position %d, the checkpoint of %s says %d (entries were inserted or removed before it)", cp.Seq, got.n, cp.At.Format(time.RFC3339), cp.Entries))
		}
	}
	return r
}
