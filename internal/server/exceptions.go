package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Risk exceptions: accepting a finding records why, until when and who decided. The person who found or owns a
// finding cannot accept it alone: their request waits for a second approver. When an exception expires the
// finding reopens (and blocks the gate again).

const evExceptionExpired = "finding.exception_expired"

func init() {
	for _, c := range []string{"paging", "siem", "notify"} {
		categoryEvents[c] = append(categoryEvents[c], evExceptionExpired)
	}
}

type acceptReq struct {
	By            string    `json:"by"`
	Justification string    `json:"justification"`
	Until         time.Time `json:"until"`
	At            time.Time `json:"at"`
}

// findingParties returns who found a finding (the requester of its first run) and everyone who owns or ever owned
// it (past_owners, kept by a trigger), so clearing the owner field does not make the owner independent.
func findingParties(ctx context.Context, tx pgx.Tx, id string) (status, finder string, owners []string, req *acceptReq, err error) {
	var owner string
	err = tx.QueryRow(ctx, `SELECT f.status, coalesce(r.requested_by,''), f.owner, f.past_owners, f.acceptance_request FROM findings f
		LEFT JOIN runs r ON r.id = f.first_run_id WHERE f.id::text=$1 FOR UPDATE OF f`, id).Scan(&status, &finder, &owner, &owners, &req)
	if errors.Is(err, pgx.ErrNoRows) {
		err = errNotFound
	}
	owners = append(owners, owner)
	return
}

// involved reports whether email found, owns or once owned the finding.
func involved(email, finder string, owners []string) bool {
	return samePerson(email, finder) || slices.ContainsFunc(owners, func(o string) bool { return samePerson(email, o) })
}

func (s *Server) acceptFinding(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		Justification string    `json:"justification"`
		AcceptedUntil time.Time `json:"accepted_until"`
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	in.Justification = strings.TrimSpace(in.Justification)
	id := r.PathValue("id")
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		g, err := loadGov(r.Context(), tx, p.OrgID)
		if err != nil {
			return err
		}
		if n := len([]rune(in.Justification)); n < g.ExceptionMinJustification || n > 4000 {
			return errf(http.StatusBadRequest, "justification must be %d-4000 characters", g.ExceptionMinJustification)
		}
		now := time.Now()
		if !in.AcceptedUntil.After(now) || in.AcceptedUntil.After(now.AddDate(0, 0, g.ExceptionMaxDays)) {
			return errf(http.StatusBadRequest, "accepted_until must be in the future and at most %d days away", g.ExceptionMaxDays)
		}
		status, finder, owners, _, err := findingParties(r.Context(), tx, id)
		if err != nil {
			return err
		}
		if status == "fixed" {
			return errf(http.StatusConflict, "a fixed finding has no risk to accept")
		}
		if involved(p.Email, finder, owners) {
			req := acceptReq{By: p.Email, Justification: in.Justification, Until: in.AcceptedUntil.UTC(), At: now.UTC()}
			if _, err := tx.Exec(r.Context(), `UPDATE findings SET acceptance_request=$2, updated_at=now() WHERE id::text=$1`, id, req); err != nil {
				return err
			}
			return audit(r.Context(), tx, p.OrgID, p.Email, "finding.accept_request", "finding/"+id, req)
		}
		return acceptNow(r.Context(), tx, p, id, in.Justification, p.Email, in.AcceptedUntil)
	})
	if err != nil {
		return err
	}
	return s.writeFinding(w, r, p, id)
}

func acceptNow(ctx context.Context, tx pgx.Tx, p *Principal, id, justification, by string, until time.Time) error {
	if _, err := tx.Exec(ctx, `UPDATE findings SET status='accepted', justification=$2, accepted_until=$3, accepted_by=$4, acceptance_request=NULL, updated_at=now()
		WHERE id::text=$1`, id, justification, until.UTC(), by); err != nil {
		return err
	}
	return audit(ctx, tx, p.OrgID, p.Email, "finding.accept", "finding/"+id, map[string]any{"justification": justification, "accepted_until": until.UTC(), "accepted_by": by})
}

// approveAcceptance is the second approver's decision on a self-acceptance request.
func (s *Server) approveAcceptance(w http.ResponseWriter, r *http.Request, p *Principal) error {
	id := r.PathValue("id")
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		status, finder, owners, req, err := findingParties(r.Context(), tx, id)
		if err != nil {
			return err
		}
		switch {
		case req == nil:
			return errf(http.StatusConflict, "no risk acceptance is waiting for approval")
		case status == "fixed":
			return errf(http.StatusConflict, "the finding was fixed meanwhile")
		case samePerson(p.Email, req.By) || involved(p.Email, finder, owners):
			return errf(http.StatusForbidden, "four-eyes: a second approver who neither found nor owns the finding must approve")
		case !req.Until.After(time.Now()):
			return errf(http.StatusConflict, "the requested exception has already expired; request it again")
		}
		return acceptNow(r.Context(), tx, p, id, req.Justification, req.By+", approved by "+p.Email, req.Until)
	})
	if err != nil {
		return err
	}
	return s.writeFinding(w, r, p, id)
}

func (s *Server) cancelAcceptance(w http.ResponseWriter, r *http.Request, p *Principal) error {
	id := r.PathValue("id")
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		_, _, _, req, err := findingParties(r.Context(), tx, id)
		if err != nil {
			return err
		}
		if req == nil {
			return errf(http.StatusConflict, "no risk acceptance is waiting for approval")
		}
		if !samePerson(req.By, p.Email) && !p.Role.AtLeast(Admin) {
			return errf(http.StatusForbidden, "only the requester or an admin can withdraw it")
		}
		if _, err := tx.Exec(r.Context(), `UPDATE findings SET acceptance_request=NULL, updated_at=now() WHERE id::text=$1`, id); err != nil {
			return err
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "finding.accept_cancel", "finding/"+id, nil)
	})
	if err != nil {
		return err
	}
	return s.writeFinding(w, r, p, id)
}

func (s *Server) writeFinding(w http.ResponseWriter, r *http.Request, p *Principal, id string) error {
	out, err := collect[Finding](s, r, p, findingSelect+` WHERE f.id::text = $1`, id)
	if err != nil {
		return err
	}
	if len(out) == 0 {
		return errNotFound
	}
	return writeJSON(w, http.StatusOK, out[0])
}

// ExpireExceptions reopens findings whose risk acceptance has expired and tells the owner's channels.
func (s *Server) ExpireExceptions(ctx context.Context) (int, error) {
	n := 0
	err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		rows, _ := tx.Query(ctx, `UPDATE findings f SET status='open', updated_at=now(), due_at = greatest(coalesce(due_at, now()), now())
			WHERE id IN (SELECT id FROM findings WHERE status='accepted' AND coalesce(accepted_until, '-infinity') <= now() FOR UPDATE SKIP LOCKED LIMIT 500)
			RETURNING f.org_id::text, f.id::text, f.subject, f.scenario_id, f.severity, f.owner, coalesce(f.accepted_by,''), coalesce(f.justification,''), f.accepted_until`)
		type exp struct {
			org, id, subject, scenario, sev, owner, by, why string
			until                                           *time.Time
		}
		list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (exp, error) {
			var e exp
			return e, r.Scan(&e.org, &e.id, &e.subject, &e.scenario, &e.sev, &e.owner, &e.by, &e.why, &e.until)
		})
		if err != nil {
			return err
		}
		for _, e := range list {
			data := map[string]any{"owner": e.owner, "accepted_by": e.by, "justification": e.why, "accepted_until": e.until}
			if err := emitEvent(ctx, tx, e.org, &Event{Type: evExceptionExpired, Severity: e.sev, FindingID: e.id, ScenarioID: e.scenario, Subject: e.subject,
				Summary: fmt.Sprintf("Risk exception expired: %s on %s is open again (owner %s)", e.scenario, e.subject, orDash(e.owner)), Path: "/findings", Actor: "scheduler",
				Data: data, dedupe: fmt.Sprintf("%s:expired:%v", e.id, e.until)}); err != nil {
				return err
			}
			payload, _ := json.Marshal(map[string]any{"type": "holdfast.finding.exception_expired", "finding_id": e.id, "subject": e.subject,
				"scenario_id": e.scenario, "severity": e.sev, "owner": e.owner, "accepted_by": e.by, "accepted_until": e.until})
			if _, err := tx.Exec(ctx, `INSERT INTO outbox (org_id, notifier_id, payload) SELECT org_id, id, $2 FROM notifiers WHERE org_id::text=$1 AND enabled`, e.org, payload); err != nil {
				return err
			}
			if err := audit(ctx, tx, e.org, "scheduler", "finding.exception_expired", "finding/"+e.id, data); err != nil {
				return err
			}
		}
		n = len(list)
		return nil
	})
	return n, err
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
