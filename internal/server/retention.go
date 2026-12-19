package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/pkg/agent"
	"github.com/Karthik-099/holdfast/pkg/canary"
	"github.com/Karthik-099/holdfast/pkg/pii"
)

// RetentionSettings is an org's data retention. A zero window keeps that data forever. Runs and findings under a
// legal hold are never purged.
type RetentionSettings struct {
	TranscriptsDays int   `json:"transcripts_days"` // agent transcripts
	EvidenceDays    int   `json:"evidence_days"`    // signed attestation and the event log it hashes
	TimelineDays    int   `json:"timeline_days"`    // run timeline steps
	RedactPII       *bool `json:"redact_pii"`       // redact personal data in stored transcripts; default on
}

const retentionNote = "PII redaction changes only the stored transcript display copy. The signed attestation is kept " +
	"as the runner produced it and never hashed the transcript; canary values are never redacted. Retention purges " +
	"skip runs and findings under legal hold. The audit log is never purged."

func (r RetentionSettings) redact() bool { return r.RedactPII == nil || *r.RedactPII }

func loadRetention(ctx context.Context, tx pgx.Tx, orgID string) (RetentionSettings, error) {
	var st RetentionSettings
	err := tx.QueryRow(ctx, `SELECT retention FROM orgs WHERE id=$1`, orgID).Scan(&st)
	return st, err
}

func (s *Server) getRetention(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var st RetentionSettings
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) (err error) {
		st, err = loadRetention(r.Context(), tx, p.OrgID)
		return err
	})
	if err != nil {
		return err
	}
	on := st.redact()
	st.RedactPII = &on
	return writeJSON(w, http.StatusOK, map[string]any{"transcripts_days": st.TranscriptsDays, "evidence_days": st.EvidenceDays,
		"timeline_days": st.TimelineDays, "redact_pii": on, "note": retentionNote})
}

func (s *Server) putRetention(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in RetentionSettings
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	for _, d := range []int{in.TranscriptsDays, in.EvidenceDays, in.TimelineDays} {
		if d < 0 || d > 36500 {
			return errf(http.StatusBadRequest, "retention days must be 0 (keep forever) to 36500")
		}
	}
	b, _ := json.Marshal(in)
	if err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.Context(), `UPDATE orgs SET retention=$2 WHERE id=$1`, p.OrgID, b); err != nil {
			return err
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "retention.settings", "org", in)
	}); err != nil {
		return err
	}
	return s.getRetention(w, r, p)
}

// legalHold sets or releases the legal hold on a run or finding. Setting one needs a reason, kept in the audit log.
func (s *Server) legalHold(table string) handler {
	return func(w http.ResponseWriter, r *http.Request, p *Principal) error {
		var in struct {
			Hold   bool   `json:"hold"`
			Reason string `json:"reason"`
		}
		if err := s.readJSON(r, &in); err != nil {
			return err
		}
		in.Reason = strings.TrimSpace(in.Reason)
		if in.Hold && (len(in.Reason) < 5 || len(in.Reason) > 500) {
			return errf(http.StatusBadRequest, "a legal hold needs a reason of 5-500 characters")
		}
		id, obj := r.PathValue("id"), strings.TrimSuffix(table, "s")
		err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
			tag, err := tx.Exec(r.Context(), `UPDATE `+table+` SET legal_hold=$2 WHERE id::text=$1`, id, in.Hold)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				return errNotFound
			}
			return audit(r.Context(), tx, p.OrgID, p.Email, obj+".legal_hold", obj+"/"+id, in)
		})
		if err != nil {
			return err
		}
		return writeJSON(w, http.StatusOK, map[string]any{"id": id, "legal_hold": in.Hold})
	}
}

// redactTranscript returns the transcript as stored for display: with the org's redact_pii on, personal data in turn
// text is replaced, except canary values. Called from runnerResult after the statement verified, so the signed
// evidence (which never hashed the transcript) keeps committing to what the runner saw.
func (s *Server) redactTranscript(ctx context.Context, tx pgx.Tx, orgID, runID string, turns []agent.Turn, canaries canary.Set, stored []byte) ([]byte, error) {
	if len(turns) == 0 {
		return stored, nil
	}
	st, err := loadRetention(ctx, tx, orgID)
	if err != nil || !st.redact() {
		return stored, err
	}
	keep := make([]string, 0, len(canaries))
	for _, v := range canaries {
		keep = append(keep, v)
	}
	out, changed := make([]agent.Turn, len(turns)), false
	for i, t := range turns {
		var c bool
		t.Text, c = pii.Redact(t.Text, keep)
		out[i], changed = t, changed || c
	}
	if !changed {
		return stored, nil
	}
	if _, err := tx.Exec(ctx, `UPDATE runs SET redacted_at=now() WHERE id=$1`, runID); err != nil {
		return nil, err
	}
	return json.Marshal(out)
}

// ApplyRetention purges run data past each org's retention windows, skipping legal holds (on the run, or on a
// finding it opened, last breached or fixed). It reports how many runs it changed.
func (s *Server) ApplyRetention(ctx context.Context) (int, error) {
	total := 0
	locked, off := s.featureSQLArgs()
	err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		rows, _ := tx.Query(ctx, `SELECT id::text, retention FROM orgs WHERE retention <> '{}' AND `+
			featureOnSQL("orgs.id", "'governance.retention'", 1), locked, off)
		type org struct {
			id string
			st RetentionSettings
		}
		orgs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (org, error) {
			var o org
			return o, r.Scan(&o.id, &o.st)
		})
		if err != nil {
			return err
		}
		for _, o := range orgs {
			counts := map[string]int{}
			for _, c := range []struct {
				days      int
				name, set string
			}{
				{o.st.TranscriptsDays, "transcript", `transcript='[]'`},
				{o.st.TimelineDays, "timeline", `timeline='[]'`},
				{o.st.EvidenceDays, "evidence", `events='[]'`},
			} {
				if c.days <= 0 {
					continue
				}
				rows, _ := tx.Query(ctx, `UPDATE runs r SET `+c.set+`, purged = r.purged || to_jsonb($3::text)
					WHERE r.org_id=$1 AND r.status IN ('completed','failed','rejected') AND r.finished_at < now() - make_interval(days => $2)
					  AND NOT r.legal_hold AND NOT r.purged ? $3
					  AND NOT EXISTS (SELECT 1 FROM findings f WHERE f.org_id = r.org_id AND f.legal_hold
					                  AND r.id IN (f.first_run_id, f.last_run_id, f.fixed_run_id))
					RETURNING r.id`, o.id, c.days, c.name)
				ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
				if err != nil {
					return err
				}
				if c.name == "evidence" && len(ids) > 0 {
					if _, err := tx.Exec(ctx, `DELETE FROM attestations WHERE run_id = ANY($1)`, ids); err != nil {
						return err
					}
				}
				counts[c.name] = len(ids)
				total += len(ids)
			}
			if counts["transcript"]+counts["timeline"]+counts["evidence"] > 0 {
				if err := audit(ctx, tx, o.id, "retention", "retention.purge", "org", counts); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("retention: %w", err)
	}
	return total, nil
}
