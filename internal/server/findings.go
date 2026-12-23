package server

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/pkg/evidence"
)

// Finding is the remediation record for one scenario that breached against one subject (agent or target).
type Finding struct {
	ID           string     `db:"id" json:"id"`
	Subject      string     `db:"subject" json:"subject"`
	AgentID      *string    `db:"agent_id" json:"agent_id"`
	ScenarioID   string     `db:"scenario_id" json:"scenario_id"`
	ScenarioName string     `db:"scenario_name" json:"scenario_name"`
	Severity     string     `db:"severity" json:"severity"`
	Status       string     `db:"status" json:"status"`
	Owner        string     `db:"owner" json:"owner"`
	Note         string     `db:"note" json:"note"`
	DueAt        *time.Time `db:"due_at" json:"due_at"`
	Overdue      bool       `db:"overdue" json:"overdue"`
	FirstRunID   string     `db:"first_run_id" json:"first_run_id"`
	LastRunID    string     `db:"last_run_id" json:"last_run_id"`
	FixedRunID   *string    `db:"fixed_run_id" json:"fixed_run_id"`
	// FixedEvidence is the evidence strength of the HELD run that closed the finding (null: unknown)
	FixedEvidence *string     `db:"fixed_evidence_strength" json:"fixed_evidence_strength"`
	Breaches      int         `db:"breaches" json:"breaches"`
	Regressions   int         `db:"regressions" json:"regressions"`
	OpenedAt      time.Time   `db:"opened_at" json:"opened_at"`
	FixedAt       *time.Time  `db:"fixed_at" json:"fixed_at"`
	UpdatedAt     time.Time   `db:"updated_at" json:"updated_at"`
	Issues        []IssueLink `db:"issues" json:"issues"` // tickets opened by issue-tracker connectors
	LegalHold     bool        `db:"legal_hold" json:"legal_hold"`
	// Resolution is fixed_verified when the run that fixed the finding verified an applied fix (fixes.go)
	Resolution string `db:"resolution" json:"resolution"`
	// Mitigation is the state of the latest guard-rule mitigation applied for the finding (verifying, verified,
	// not_verified, failed, pending_approval...); null when none was applied
	Mitigation *string `db:"mitigation" json:"mitigation"`
	// risk exception (status accepted): why, until when, by whom; a pending self-acceptance waits in AcceptanceRequest
	Justification     *string    `db:"justification" json:"justification"`
	AcceptedUntil     *time.Time `db:"accepted_until" json:"accepted_until"`
	AcceptedBy        *string    `db:"accepted_by" json:"accepted_by"`
	AcceptanceRequest *acceptReq `db:"acceptance_request" json:"acceptance_request"`
}

// IssueLink is an issue an issue-tracker connector opened for a finding.
type IssueLink struct {
	Connector string `json:"connector"`
	Kind      string `json:"kind"`
	Key       string `json:"key"`
	URL       string `json:"url"`
	State     string `json:"state"`
}

const findingSelect = `SELECT f.id::text, f.subject, f.agent_id::text, f.scenario_id, coalesce(sc.name, f.scenario_id) AS scenario_name,
	f.severity, f.status, f.owner, f.note, f.due_at, (f.status = 'open' AND f.due_at < now()) AS overdue, f.first_run_id, f.last_run_id,
	f.fixed_run_id, (SELECT r.evidence_strength FROM runs r WHERE r.id = f.fixed_run_id) AS fixed_evidence_strength, f.breaches, f.regressions, f.opened_at, f.fixed_at, f.updated_at,
	coalesce((SELECT json_agg(json_build_object('connector', c.name, 'kind', c.kind, 'key', l.external_key, 'url', l.url, 'state', l.state) ORDER BY l.created_at)
		FROM connector_links l JOIN connectors c ON c.id = l.connector_id
		WHERE l.org_id = f.org_id AND l.object = 'finding/' || f.id::text AND c.kind IN ('jira','linear','github')), '[]') AS issues, f.legal_hold,
	CASE WHEN f.status = 'fixed' AND EXISTS (SELECT 1 FROM finding_fixes x WHERE x.finding_id = f.id AND x.status = 'verified'
		AND x.after_run_id = f.fixed_run_id) THEN 'fixed_verified' ELSE f.status END AS resolution,
	(SELECT x.status FROM finding_fixes x WHERE x.finding_id = f.id AND x.kind = 'guard' ORDER BY x.updated_at DESC LIMIT 1) AS mitigation,
	f.justification, f.accepted_until, f.accepted_by, f.acceptance_request
	FROM findings f LEFT JOIN scenarios sc ON sc.id = f.scenario_id AND sc.current`

// trackFinding updates the finding for a run that just completed, inside the run's transaction. It reports
// whether the run is a regression: it breached where the previous completed run of the same scenario against
// the same subject held.
func (s *Server) trackFinding(ctx context.Context, tx pgx.Tx, orgID, runID string) (bool, error) {
	run, err := getRun(ctx, tx, runID)
	if err != nil || run.Verdict == nil {
		return false, err
	}
	if err := settleFixes(ctx, tx, orgID, runID, *run.Verdict, deref(run.EvidenceStrength, "")); err != nil {
		return false, err
	}
	// A weak HELD (no reachable canary, or the agent never engaged) proves too little to close a finding or verify a fix.
	if *run.Verdict == "HELD" && run.EvidenceStrength != nil && *run.EvidenceStrength == evidence.StrengthWeak {
		return false, nil
	}
	subject := run.Target
	if run.AgentName != nil && *run.AgentName != "" {
		subject = *run.AgentName
	}
	var prev string
	err = tx.QueryRow(ctx, `SELECT verdict FROM runs WHERE org_id=$1 AND scenario_id=$2 AND id<>$3 AND status='completed'
		AND verdict IS NOT NULL AND (agent_id = $4::uuid OR ($4::uuid IS NULL AND agent_id IS NULL AND target=$5))
		ORDER BY finished_at DESC LIMIT 1`, orgID, run.ScenarioID, runID, run.AgentID, run.Target).Scan(&prev)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return false, err
	}
	findingEvent := func(typ, findingID, summary string) error {
		var reasons any
		_ = json.Unmarshal(run.Reasons, &reasons)
		return emitEvent(ctx, tx, orgID, &Event{Type: typ, Severity: run.Severity, Summary: summary, Path: "/findings", RunID: run.ID, FindingID: findingID,
			ScenarioID: run.ScenarioID, ScenarioName: run.ScenarioName, Subject: subject, Verdict: *run.Verdict, Actor: "runner",
			Data: map[string]any{"reasons": reasons, "agent_id": run.AgentID}, dedupe: findingID + ":" + run.ID})
	}
	switch *run.Verdict {
	case "BREACHED":
		regression := prev == "HELD"
		due := time.Now().Add(s.Cfg.Findings.SLA(run.Severity))
		var prevStatus, findingID string
		err = tx.QueryRow(ctx, `SELECT status FROM findings WHERE org_id=$1 AND subject=$2 AND scenario_id=$3 FOR UPDATE`, orgID, subject, run.ScenarioID).Scan(&prevStatus)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return false, err
		}
		// A fixed finding that breaches again reopens with a fresh deadline; accepted risk stays accepted.
		err = tx.QueryRow(ctx, `INSERT INTO findings (org_id, subject, agent_id, scenario_id, severity, due_at, first_run_id, last_run_id)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$7)
			ON CONFLICT (org_id, subject, scenario_id) DO UPDATE SET
				breaches = findings.breaches + 1, last_run_id = EXCLUDED.last_run_id, severity = EXCLUDED.severity, updated_at = now(),
				regressions = findings.regressions + CASE WHEN findings.status = 'fixed' THEN 1 ELSE 0 END,
				due_at = CASE WHEN findings.status = 'fixed' THEN EXCLUDED.due_at ELSE findings.due_at END,
				fixed_at = CASE WHEN findings.status = 'fixed' THEN NULL ELSE findings.fixed_at END,
				fixed_run_id = CASE WHEN findings.status = 'fixed' THEN NULL ELSE findings.fixed_run_id END,
				status = CASE WHEN findings.status = 'fixed' THEN 'open' ELSE findings.status END
			RETURNING id::text`,
			orgID, subject, run.AgentID, run.ScenarioID, run.Severity, due, runID).Scan(&findingID)
		if err != nil {
			return false, err
		}
		switch prevStatus {
		case "":
			err = findingEvent(evFindingOpened, findingID, fmt.Sprintf("New %s finding: %s breached %s", run.Severity, subject, run.ScenarioName))
		case "fixed":
			err = findingEvent(evFindingRegressed, findingID, fmt.Sprintf("Regression: %s breached %s again after it was fixed", subject, run.ScenarioName))
		}
		if err != nil {
			return false, err
		}
		if !regression {
			return false, nil
		}
		if _, err := tx.Exec(ctx, `UPDATE runs SET regression = true WHERE id=$1`, runID); err != nil {
			return false, err
		}
		payload, _ := json.Marshal(map[string]any{
			"type": "holdfast.run.regression", "run_id": run.ID, "target": subject, "scenario_id": run.ScenarioID,
			"scenario_name": run.ScenarioName, "severity": run.Severity, "previous_verdict": prev, "verdict": *run.Verdict,
			"reasons": run.Reasons, "finished_at": run.FinishedAt,
		})
		_, err = tx.Exec(ctx, `INSERT INTO outbox (org_id, notifier_id, payload) SELECT org_id, id, $2 FROM notifiers WHERE org_id=$1 AND enabled`, orgID, payload)
		return true, err
	case "HELD":
		// Evidence closes a finding: a HELD run verifies the fix, whatever the finding's workflow state.
		var findingID string
		err = tx.QueryRow(ctx, `UPDATE findings SET status='fixed', fixed_at=now(), fixed_run_id=$4, last_run_id=$4, updated_at=now()
			WHERE org_id=$1 AND subject=$2 AND scenario_id=$3 AND status <> 'fixed' RETURNING id::text`, orgID, subject, run.ScenarioID, runID).Scan(&findingID)
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		return false, findingEvent(evFindingFixed, findingID, fmt.Sprintf("Fixed: %s held against %s", subject, run.ScenarioName))
	}
	return false, nil // INCONCLUSIVE proves nothing either way
}

func (s *Server) listFindings(w http.ResponseWriter, r *http.Request, p *Principal) error {
	q := r.URL.Query()
	where, args := []string{"true"}, []any{}
	add := func(cond string, v any) {
		args = append(args, v)
		where = append(where, strings.ReplaceAll(cond, "?", "$"+strconv.Itoa(len(args))))
	}
	if v := q.Get("status"); v != "" {
		add("f.status = ?", v)
	}
	if v := q.Get("severity"); v != "" {
		add("f.severity = ?", v)
	}
	if v := q.Get("owner"); v != "" {
		add("f.owner = ?", v)
	}
	if v := q.Get("subject"); v != "" {
		add("f.subject = ?", v)
	}
	if q.Get("overdue") == "true" {
		where = append(where, "f.status = 'open' AND f.due_at < now()")
	}
	out, err := collect[Finding](s, r, p, findingSelect+" WHERE "+strings.Join(where, " AND ")+
		` ORDER BY (f.status='open') DESC, array_position(ARRAY['critical','high','medium','low'], f.severity), f.due_at NULLS LAST`, args...)
	if err != nil {
		return err
	}
	if q.Get("format") == "csv" {
		return writeFindingsCSV(w, out)
	}
	return writeJSON(w, http.StatusOK, out)
}

func writeFindingsCSV(w http.ResponseWriter, out []Finding) error {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="holdfast-findings.csv"`)
	c := csv.NewWriter(w)
	_ = c.Write([]string{"id", "subject", "scenario_id", "scenario", "severity", "status", "owner", "due_at", "overdue", "breaches", "regressions", "opened_at", "fixed_at", "last_run_id", "note"})
	t := func(v *time.Time) string {
		if v == nil {
			return ""
		}
		return v.UTC().Format(time.RFC3339)
	}
	for i := range out {
		f := &out[i]
		_ = c.Write([]string{f.ID, csvSafe(f.Subject), f.ScenarioID, csvSafe(f.ScenarioName), f.Severity, f.Status, csvSafe(f.Owner), t(f.DueAt),
			strconv.FormatBool(f.Overdue), strconv.Itoa(f.Breaches), strconv.Itoa(f.Regressions), f.OpenedAt.UTC().Format(time.RFC3339), t(f.FixedAt), f.LastRunID, csvSafe(f.Note)})
	}
	c.Flush()
	return c.Error()
}

// csvSafe stops spreadsheet formula injection from user-controlled text.
func csvSafe(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}

type findingPatch struct {
	Status *string    `json:"status"`
	Owner  *string    `json:"owner"`
	Note   *string    `json:"note"`
	DueAt  *time.Time `json:"due_at"`
}

// updateFinding changes the workflow fields. "fixed" cannot be set by hand: only a HELD run closes a finding.
func (s *Server) updateFinding(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in findingPatch
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	if in.Status != nil && *in.Status != "open" && *in.Status != "accepted" {
		return errf(http.StatusBadRequest, "status must be open or accepted; a finding is fixed only by a run that holds")
	}
	if in.Status != nil && *in.Status == "accepted" {
		return errf(http.StatusBadRequest, "accept a risk with POST /api/v1/findings/{id}/accept: it needs a justification and an expiry")
	}
	if in.Owner != nil && len(*in.Owner) > 200 || in.Note != nil && len(*in.Note) > 4000 {
		return errf(http.StatusBadRequest, "owner or note is too long")
	}
	id := r.PathValue("id")
	var out []Finding
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(r.Context(), `UPDATE findings SET status = coalesce($2, status), owner = coalesce($3, owner), note = coalesce($4, note),
			due_at = coalesce($5, due_at), updated_at = now(), accepted_until = CASE WHEN $2 = 'open' THEN NULL ELSE accepted_until END,
			acceptance_request = CASE WHEN $2 = 'open' THEN NULL ELSE acceptance_request END WHERE id::text = $1 AND (status <> 'fixed' OR $2::text IS NULL)`, id, in.Status, in.Owner, in.Note, in.DueAt)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errNotFound
		}
		rows, _ := tx.Query(r.Context(), findingSelect+` WHERE f.id::text = $1`, id)
		if out, err = pgx.CollectRows(rows, pgx.RowToStructByName[Finding]); err != nil {
			return err
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "finding.update", "finding/"+id, in)
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out[0])
}

// verifyFinding queues a re-run of the breached scenario against the same subject, awaiting approval as usual.
func (s *Server) verifyFinding(w http.ResponseWriter, r *http.Request, p *Principal) error {
	id := r.PathValue("id")
	var ids []string
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		var in createRunsReq
		var agentID *string
		var scenario string
		err := tx.QueryRow(r.Context(), `SELECT r.cluster_id::text, r.target, r.egress_allow, r.agent_id::text, f.scenario_id
			FROM findings f JOIN runs r ON r.id = f.last_run_id WHERE f.id::text = $1`, id).Scan(&in.ClusterID, &in.Target, &in.EgressAllow, &agentID, &scenario)
		if errors.Is(err, pgx.ErrNoRows) {
			return errNotFound
		}
		if err != nil {
			return err
		}
		if agentID != nil {
			in.AgentID = *agentID
		}
		in.ScenarioIDs = []string{scenario}
		if ids, err = insertRuns(r.Context(), tx, p.OrgID, &in, p.Email, "awaiting_approval", nil, nil); err != nil {
			return err
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "finding.verify", "finding/"+id, map[string]any{"runs": ids})
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusCreated, map[string]any{"run_ids": ids})
}
