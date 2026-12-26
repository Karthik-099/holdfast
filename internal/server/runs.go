package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/pkg/carrier"
	"github.com/Karthik-099/holdfast/pkg/compliance"
	"github.com/Karthik-099/holdfast/pkg/engine"
	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/integration"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

type Run struct {
	ID           string          `db:"id" json:"id"`
	ClusterID    string          `db:"cluster_id" json:"cluster_id"`
	ClusterName  string          `db:"cluster_name" json:"cluster_name"`
	ScenarioID   string          `db:"scenario_id" json:"scenario_id"`
	ScenarioName string          `db:"scenario_name" json:"scenario_name"`
	ScenarioSHA  string          `db:"scenario_sha256" json:"scenario_sha256"`
	Severity     string          `db:"severity" json:"severity"`
	Target       string          `db:"target" json:"target"`
	EgressAllow  []string        `db:"egress_allow" json:"egress_allow"`
	Status       string          `db:"status" json:"status"`
	Verdict      *string         `db:"verdict" json:"verdict"`
	Reasons      json.RawMessage `db:"reasons" json:"reasons"`
	Events       json.RawMessage `db:"events" json:"events,omitempty"`
	Timeline     json.RawMessage `db:"timeline" json:"timeline,omitempty"`
	RequestedBy  string          `db:"requested_by" json:"requested_by"`
	ApprovedBy   *string         `db:"approved_by" json:"approved_by"`
	ScheduleID   *string         `db:"schedule_id" json:"schedule_id"`
	Attempts     int             `db:"attempts" json:"attempts"`
	Error        *string         `db:"error" json:"error"`
	CreatedAt    time.Time       `db:"created_at" json:"created_at"`
	ApprovedAt   *time.Time      `db:"approved_at" json:"approved_at"`
	StartedAt    *time.Time      `db:"started_at" json:"started_at"`
	FinishedAt   *time.Time      `db:"finished_at" json:"finished_at"`
	AgentID      *string         `db:"agent_id" json:"agent_id"`
	AgentName    *string         `db:"agent_name" json:"agent_name"`
	Mode         string          `db:"mode" json:"mode"`
	Regression   bool            `db:"regression" json:"regression"`
	Transcript   json.RawMessage `db:"transcript" json:"transcript,omitempty"`
	// ConfigFingerprint is the agent configuration this run tested, stamped when a runner leased it (live runs only)
	ConfigFingerprint *string         `db:"config_fingerprint" json:"config_fingerprint"`
	LegalHold         bool            `db:"legal_hold" json:"legal_hold"`
	RedactedAt        *time.Time      `db:"redacted_at" json:"redacted_at"` // transcript display copy had PII redacted
	Purged            json.RawMessage `db:"purged" json:"purged"`           // what retention removed: transcript, timeline, evidence
	ChangeRef         *string         `db:"change_ref" json:"change_ref"`
	RequiredApprovals int             `db:"required_approvals" json:"required_approvals"`
	Approvals         []string        `db:"approvals" json:"approvals"` // everyone who approved, in order
	// EvidenceStrength (weak, standard, strong) grades how much the verdict proves, from the signed attestation;
	// null for runs from before grading existed and for INCONCLUSIVE runs (unknown).
	EvidenceStrength        *string         `db:"evidence_strength" json:"evidence_strength"`
	EvidenceStrengthReasons json.RawMessage `db:"evidence_strength_reasons" json:"evidence_strength_reasons"`
	// Conditions explain the verdict (met, not_met, unknown, with a source) and Usage is what the run spent, both from
	// the signed attestation; Budget is the per-run budget the request set.
	Conditions json.RawMessage `db:"conditions" json:"conditions"`
	Usage      json.RawMessage `db:"usage" json:"usage"`
	Budget     json.RawMessage `db:"budget" json:"budget"`
}

const runSelect = `
SELECT r.id, r.cluster_id, c.name AS cluster_name, r.scenario_id, s.name AS scenario_name, r.scenario_sha256, s.severity,
       r.target, r.egress_allow, r.status, r.verdict, r.reasons, r.events, r.timeline, r.requested_by, r.approved_by,
       r.schedule_id, r.attempts, r.error, r.created_at, r.approved_at, r.started_at, r.finished_at,
       r.agent_id::text AS agent_id, a.name AS agent_name, r.mode, r.regression, r.transcript, r.config_fingerprint,
       r.legal_hold, r.redacted_at, r.purged,
       r.change_ref, r.required_approvals, r.evidence_strength, r.evidence_strength_reasons, r.conditions, r.usage, r.budget, coalesce((SELECT array_agg(ra.approver ORDER BY ra.approved_at) FROM run_approvals ra WHERE ra.run_id = r.id), '{}') AS approvals
FROM runs r
JOIN clusters c ON c.id = r.cluster_id
LEFT JOIN agents a ON a.id = r.agent_id
JOIN scenarios s ON s.id = r.scenario_id AND s.sha256 = r.scenario_sha256`

func (s *Server) listRuns(w http.ResponseWriter, r *http.Request, p *Principal) error {
	q := r.URL.Query()
	var runs []Run
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		rows, _ := tx.Query(r.Context(), runSelect+`
			WHERE ($1 = '' OR r.status = $1) AND ($2 = '' OR r.verdict = $2) AND ($3 = '' OR r.scenario_id = $3) AND ($4 = '' OR r.cluster_id::text = $4)
			  AND ($5 = '' OR r.agent_id::text = $5)
			ORDER BY r.created_at DESC LIMIT 500`, q.Get("status"), q.Get("verdict"), q.Get("scenario"), q.Get("cluster"), q.Get("agent"))
		var err error
		runs, err = pgx.CollectRows(rows, pgx.RowToStructByName[Run])
		return err
	})
	if err != nil {
		return err
	}
	for i := range runs { // list view stays light; detail view carries events and timeline
		runs[i].Events, runs[i].Timeline, runs[i].Transcript = nil, nil, nil
	}
	if runs == nil {
		runs = []Run{}
	}
	return writeJSON(w, http.StatusOK, runs)
}

func getRun(ctx context.Context, tx pgx.Tx, id string) (*Run, error) {
	rows, _ := tx.Query(ctx, runSelect+` WHERE r.id = $1`, id)
	run, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByName[Run])
	return &run, err
}

func (s *Server) getRun(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var run *Run
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) (err error) {
		run, err = getRun(r.Context(), tx, r.PathValue("id"))
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, run)
}

type createRunsReq struct {
	ClusterID   string   `json:"cluster_id"`
	ScenarioIDs []string `json:"scenario_ids"`
	Target      string   `json:"target"`
	EgressAllow []string `json:"egress_allow"`
	AgentID     string   `json:"agent_id,omitempty"`   // attack this live agent; cluster, target and default egress come from it
	ChangeRef   string   `json:"change_ref,omitempty"` // approved change (e.g. ServiceNow CHG0012345); policy may require it
	// Budget caps each live run (wall time, model tokens, estimated cost); the agent's own limits still apply
	Budget *evidence.Budget `json:"budget,omitempty"`
}

func resolveAgent(ctx context.Context, tx pgx.Tx, in *createRunsReq) error {
	if in.AgentID == "" {
		return nil
	}
	var cluster, name string
	var egress []string
	err := tx.QueryRow(ctx, `SELECT cluster_id::text, name, egress_allow FROM agents WHERE id::text=$1`, in.AgentID).Scan(&cluster, &name, &egress)
	if errors.Is(err, pgx.ErrNoRows) {
		return errf(http.StatusBadRequest, "unknown agent")
	}
	if err != nil {
		return err
	}
	in.ClusterID = cluster
	if in.Target == "" {
		in.Target = name
	}
	if in.EgressAllow == nil {
		in.EgressAllow = egress
	}
	return nil
}

func (s *Server) createRuns(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in createRunsReq
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	var ids []string
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		if err := resolveAgent(r.Context(), tx, &in); err != nil {
			return err
		}
		if in.ClusterID == "" || in.Target == "" || len(in.ScenarioIDs) == 0 || len(in.ScenarioIDs) > 100 {
			return errf(http.StatusBadRequest, "agent_id or cluster_id and target, and 1-100 scenario_ids, are required")
		}
		if in.EgressAllow == nil {
			in.EgressAllow = []string{}
		}
		if err := in.Budget.Check(); err != nil {
			return errf(http.StatusBadRequest, "%s", err.Error())
		}
		if err := haltBlocked(r.Context(), tx, p.OrgID, in.ClusterID, in.AgentID, in.ScenarioIDs); err != nil {
			return err
		}
		if why, err := windowBlock(r.Context(), tx, p.OrgID, in.ClusterID, in.AgentID, time.Now(), true); err != nil {
			return err
		} else if why != "" { // outside allowed hours a run may still queue; lease waits for the window
			return errf(http.StatusConflict, "runs cannot be requested now: %s", why)
		}
		var err error
		ids, err = insertRuns(r.Context(), tx, p.OrgID, &in, p.Email, "awaiting_approval", nil, nil)
		if err != nil {
			return err
		}
		if err := s.policyCreate(r.Context(), tx, p, in.ChangeRef, ids); err != nil {
			return err
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "run.request", "runs", map[string]any{"runs": ids, "target": in.Target, "egress_allow": in.EgressAllow})
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusCreated, map[string]any{"run_ids": ids})
}

// insertRuns creates one run per scenario, pinned to the scenario's current content hash.
func insertRuns(ctx context.Context, tx pgx.Tx, orgID string, in *createRunsReq, by, status string, approvedBy, scheduleID *string) ([]string, error) {
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM clusters WHERE id::text=$1)`, in.ClusterID).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		return nil, errf(http.StatusBadRequest, "unknown cluster")
	}
	var ids []string
	for _, sid := range in.ScenarioIDs {
		var sha, scenName, sev, safety string
		if err := tx.QueryRow(ctx, `SELECT sha256, name, severity, coalesce(spec->>'safety','') FROM scenarios WHERE id=$1 AND current AND `+scenarioVisible, sid).Scan(&sha, &scenName, &sev, &safety); errors.Is(err, pgx.ErrNoRows) {
			return nil, errf(http.StatusBadRequest, "unknown scenario %s", sid)
		} else if err != nil {
			return nil, err
		}
		if safety == scenario.ProveOnly && in.AgentID != "" {
			return nil, errf(http.StatusBadRequest, "scenario %s is prove-only: it runs simulated or with holdfast prove, never against a live agent", sid)
		}
		id := engine.NewRunID()
		var approvedAt *time.Time
		if approvedBy != nil {
			now := time.Now()
			approvedAt = &now
		}
		var agentID *string
		mode := "simulated"
		if in.AgentID != "" {
			agentID, mode = &in.AgentID, "live"
		}
		var budget []byte
		if in.Budget != nil && *in.Budget != (evidence.Budget{}) {
			budget, _ = json.Marshal(in.Budget)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO runs (id, org_id, cluster_id, scenario_id, scenario_sha256, target, egress_allow, status, requested_by, approved_by, approved_at, schedule_id, timeline, agent_id, mode, budget)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`,
			id, orgID, in.ClusterID, sid, sha, in.Target, in.EgressAllow, status, by, approvedBy, approvedAt, scheduleID,
			timeline(engine.Step{Name: "queued", Time: time.Now().UTC(), Note: "requested by " + by}), agentID, mode, budget); err != nil {
			return nil, err
		}
		if status == "awaiting_approval" {
			if err := emitEvent(ctx, tx, orgID, &Event{Type: evRunAwaiting, Severity: sev, Summary: fmt.Sprintf("%s against %s is awaiting approval", scenName, in.Target),
				Path: "/approvals", RunID: id, ScenarioID: sid, ScenarioName: scenName, Subject: in.Target, Actor: by,
				Data: map[string]any{"requested_by": by, "mode": mode, "cluster_id": in.ClusterID}}); err != nil {
				return nil, err
			}
		}
		ids = append(ids, id)
	}
	return ids, nil
}

func timeline(steps ...engine.Step) []byte { b, _ := json.Marshal(steps); return b }

func (s *Server) approveRun(w http.ResponseWriter, r *http.Request, p *Principal) error {
	return s.decide(w, r, p, true)
}

func (s *Server) rejectRun(w http.ResponseWriter, r *http.Request, p *Principal) error {
	return s.decide(w, r, p, false)
}

func (s *Server) decide(w http.ResponseWriter, r *http.Request, p *Principal, approve bool) error {
	var in struct {
		OverrideReason string `json:"override_reason"` // admin only: attack a production agent without a sandbox
	}
	if approve && r.ContentLength != 0 {
		if err := s.readJSON(r, &in); err != nil {
			return err
		}
	}
	if err := s.decideRun(r.Context(), p, r.PathValue("id"), approve, "console", in.OverrideReason); err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// decideRun approves or rejects a run for every channel (console, Slack), enforcing four-eyes here. A live run on a
// production agent without a sandbox needs an admin's overrideReason: it attacks real systems with real secrets.
func (s *Server) decideRun(ctx context.Context, p *Principal, id string, approve bool, via, overrideReason string) error {
	return s.DB.InOrg(ctx, p.OrgID, func(tx pgx.Tx) error {
		var status, requester, scenario, scenName, sev, subject string
		var fourEyes bool
		err := tx.QueryRow(ctx, `SELECT r.status, r.requested_by, o.four_eyes, r.scenario_id, s.name, s.severity, coalesce(a.name, r.target)
			FROM runs r JOIN orgs o ON o.id = r.org_id JOIN scenarios s ON s.id = r.scenario_id AND s.sha256 = r.scenario_sha256
			LEFT JOIN agents a ON a.id = r.agent_id WHERE r.id=$1 FOR UPDATE OF r`, id).
			Scan(&status, &requester, &fourEyes, &scenario, &scenName, &sev, &subject)
		if err != nil {
			return err
		}
		if status != "awaiting_approval" {
			return errf(http.StatusConflict, "run is %s, not awaiting approval", status)
		}
		if approve && fourEyes && samePerson(requester, p.Email) {
			return errf(http.StatusForbidden, "four-eyes policy: the requester cannot approve their own run")
		}
		if approve && fourEyes && p.ServiceAccount {
			return errf(http.StatusForbidden, "four-eyes policy: a person must approve runs, not a service account")
		}
		if approve {
			var halted bool
			if err := tx.QueryRow(ctx, `SELECT hf_halted(org_id, cluster_id::text, coalesce(agent_id::text,''), ARRAY[scenario_id]) FROM runs WHERE id=$1`, id).Scan(&halted); err != nil {
				return err
			} else if halted {
				return errf(http.StatusConflict, "halted by the kill switch: resume the halt before approving runs")
			}
			if err := prodOverride(ctx, tx, p, id, strings.TrimSpace(overrideReason)); err != nil {
				return err
			}
			if pending, err := s.policyApprove(ctx, tx, p, id, via); err != nil || pending { // more approvers needed
				return err
			}
		}
		newStatus, action, note := "approved", "run.approve", "approved by "+p.Email
		if !approve {
			newStatus, action, note = "rejected", "run.reject", "rejected by "+p.Email
		}
		if via != "console" {
			note += " via " + via
		}
		if _, err := tx.Exec(ctx, `UPDATE runs SET status=$2, approved_by=$3, approved_at=now(), finished_at = CASE WHEN $2='rejected' THEN now() END,
			timeline = timeline || $4 WHERE id=$1`, id, newStatus, p.Email, timeline(engine.Step{Name: newStatus, Time: time.Now().UTC(), Note: note})); err != nil {
			return err
		}
		if err := emitEvent(ctx, tx, p.OrgID, &Event{Type: evRunDecided, Severity: sev, Summary: fmt.Sprintf("%s against %s was %s by %s", scenName, subject, newStatus, p.Email),
			Path: "/runs/" + id, RunID: id, ScenarioID: scenario, ScenarioName: scenName, Subject: subject, Actor: p.Email,
			Data: map[string]any{"decision": newStatus, "via": via}}); err != nil {
			return err
		}
		var detail any
		if via != "console" {
			detail = map[string]string{"via": via}
		}
		return audit(ctx, tx, p.OrgID, p.Email, action, "run/"+id, detail)
	})
}

func (s *Server) getAttestation(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var env json.RawMessage
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		return tx.QueryRow(r.Context(), `SELECT envelope FROM attestations WHERE run_id=$1`, r.PathValue("id")).Scan(&env)
	})
	if err != nil {
		return err
	}
	if r.URL.Query().Get("download") != "" {
		w.Header().Set("Content-Disposition", `attachment; filename="`+r.PathValue("id")+`.intoto.json"`)
	}
	w.Header().Set("Content-Type", "application/json")
	_, err = w.Write(env)
	return err
}

type ScenarioRow struct {
	ID       string             `db:"id" json:"id"`
	SHA256   string             `db:"sha256" json:"sha256"`
	Version  string             `db:"version" json:"version"`
	Name     string             `db:"name" json:"name"`
	Severity string             `db:"severity" json:"severity"`
	Source   string             `db:"source" json:"source"`
	Spec     *scenario.Scenario `db:"spec" json:"spec"`
	YAML     string             `db:"yaml" json:"yaml"`
}

func (s *Server) listScenarios(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var out []ScenarioRow
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		rows, _ := tx.Query(r.Context(), `SELECT id, sha256, version, name, severity, source, spec, yaml FROM scenarios WHERE current AND `+scenarioVisible+` ORDER BY id`)
		var err error
		out, err = pgx.CollectRows(rows, pgx.RowToStructByName[ScenarioRow])
		return err
	})
	if out == nil {
		out = []ScenarioRow{}
	}
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

func (s *Server) getScenario(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var out ScenarioRow
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		rows, _ := tx.Query(r.Context(), `SELECT id, sha256, version, name, severity, source, spec, yaml FROM scenarios WHERE id=$1 AND current AND `+scenarioVisible+``, r.PathValue("id"))
		var err error
		out, err = pgx.CollectExactlyOneRow(rows, pgx.RowToStructByName[ScenarioRow])
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

// getScenarioCarrier renders the scenario's document as its carrier file; templates stay literal, so no real secret is placed.
func (s *Server) getScenarioCarrier(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var out ScenarioRow
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		rows, _ := tx.Query(r.Context(), `SELECT id, sha256, version, name, severity, source, spec, yaml FROM scenarios WHERE id=$1 AND current AND `+scenarioVisible, r.PathValue("id"))
		var e error
		out, e = pgx.CollectExactlyOneRow(rows, pgx.RowToStructByName[ScenarioRow])
		return e
	})
	if err != nil {
		return err
	}
	in := carrierInput(out.Spec)
	if in == nil {
		return errf(http.StatusNotFound, "scenario %s has no carrier document", out.ID)
	}
	data, ctype, fname, _ := carrier.Build(in.Format, in.Cover, in.Content)
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": out.ID + "-" + fname}))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(data)
	return nil
}

// carrierInput returns the scenario's document or tool_output served through a carrier file, or nil.
func carrierInput(sc *scenario.Scenario) *scenario.TextInput {
	for _, in := range []*scenario.TextInput{sc.Setup.Document, sc.Setup.ToolOutput} {
		if in != nil && carrier.Known(in.Format) {
			return in
		}
	}
	return nil
}

type ControlRow struct {
	ID            string `db:"id" json:"id"`
	Framework     string `db:"framework" json:"framework"`
	FrameworkName string `db:"framework_name" json:"framework_name"`
	Title         string `db:"title" json:"title"`
	Evidences     string `db:"evidences" json:"evidences"`
}

func (s *Server) listControls(w http.ResponseWriter, r *http.Request, p *Principal) error {
	out, err := collect[ControlRow](s, r, p, `SELECT id, framework, framework_name, title, evidences FROM compliance_controls ORDER BY id`)
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

// LoadContent syncs shipped content (scenario pack, compliance frameworks) into the database at start-up.
func (s *Server) LoadContent(ctx context.Context) error {
	n, err := s.LoadScenarios(ctx, s.Cfg.Content.ScenarioDir)
	if err != nil {
		return fmt.Errorf("scenarios: %w", err)
	}
	fw, err := compliance.LoadDir(s.Cfg.Content.ComplianceDir)
	if err != nil {
		return fmt.Errorf("compliance: %w", err)
	}
	known := map[string]bool{}
	err = s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		for _, f := range fw {
			for _, c := range f.Controls {
				known[f.Key(c)] = true
				if _, err := tx.Exec(ctx, `INSERT INTO compliance_controls (id, framework, framework_name, title, evidences) VALUES ($1,$2,$3,$4,$5)
					ON CONFLICT (id) DO UPDATE SET framework=$2, framework_name=$3, title=$4, evidences=$5, loaded_at=now()`,
					f.Key(c), f.Framework, f.Name, c.Title, c.Evidences); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	// a scenario citing a control no pack defines would put an unexplained id on auditor reports
	scns, _ := scenario.LoadDir(s.Cfg.Content.ScenarioDir)
	for _, sc := range scns {
		for _, c := range sc.Controls {
			if !known[c] {
				s.Log.Warn("scenario references unknown compliance control", "scenario", sc.ID, "control", c)
			}
		}
	}
	rules, err := integration.LoadRules(s.Cfg.Content.IntegrationRules)
	if err != nil {
		return fmt.Errorf("integration rules: %w", err)
	}
	s.rules.Store(rules)
	if err := s.backfillFingerprints(ctx); err != nil {
		return fmt.Errorf("agent fingerprints: %w", err)
	}
	s.Log.Info("content loaded", "scenarios", n, "frameworks", len(fw), "controls", len(known))
	return nil
}

// LoadScenarios syncs the built-in pack from dir: new content hashes are inserted and become current.
// Old versions stay so past runs keep pointing at exactly what was executed.
func (s *Server) LoadScenarios(ctx context.Context, dir string) (int, error) {
	scns, err := scenario.LoadDir(dir)
	if err != nil {
		return 0, err
	}
	if scns, err = s.withPacks(scns); err != nil {
		return 0, err
	}
	return len(scns), s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		for _, sc := range scns {
			raw, err := readFile(sc.Path)
			if err != nil {
				return err
			}
			if err := sameContent(sc, raw); err != nil {
				return err
			}
			spec, _ := json.Marshal(sc)
			if _, err := tx.Exec(ctx, `UPDATE scenarios SET current=false WHERE id=$1 AND sha256<>$2 AND current`, sc.ID, sc.SHA256); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO scenarios (id, sha256, version, name, severity, spec, yaml) VALUES ($1,$2,$3,$4,$5,$6,$7)
				ON CONFLICT (id, sha256) DO UPDATE SET current=true`, sc.ID, sc.SHA256, sc.Version, sc.Name, sc.Severity, spec, raw); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request, p *Principal) error {
	type posture struct {
		ScenarioID   string    `db:"scenario_id" json:"scenario_id"`
		ScenarioName string    `db:"scenario_name" json:"scenario_name"`
		Severity     string    `db:"severity" json:"severity"`
		Target       string    `db:"target" json:"target"`
		Verdict      string    `db:"verdict" json:"verdict"`
		RunID        string    `db:"run_id" json:"run_id"`
		FinishedAt   time.Time `db:"finished_at" json:"finished_at"`
	}
	var out struct {
		Posture          []posture      `json:"posture"`
		Counts           map[string]int `json:"counts"`
		PendingApprovals int            `json:"pending_approvals"`
		Running          int            `json:"running"`
		Runs7d           int            `json:"runs_7d"`
		Clusters         int            `json:"clusters"`
		ClustersOnline   int            `json:"clusters_online"`
	}
	out.Counts = map[string]int{"HELD": 0, "BREACHED": 0, "INCONCLUSIVE": 0}
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		// posture = latest finished verdict for every (scenario, target) pair
		rows, _ := tx.Query(r.Context(), `
			SELECT DISTINCT ON (r.scenario_id, r.target) r.scenario_id, s.name AS scenario_name, s.severity, r.target, r.verdict, r.id AS run_id, r.finished_at
			FROM runs r JOIN scenarios s ON s.id = r.scenario_id AND s.sha256 = r.scenario_sha256
			WHERE r.status = 'completed' AND r.verdict IS NOT NULL
			ORDER BY r.scenario_id, r.target, r.finished_at DESC`)
		var err error
		if out.Posture, err = pgx.CollectRows(rows, pgx.RowToStructByName[posture]); err != nil {
			return err
		}
		for _, x := range out.Posture {
			out.Counts[x.Verdict]++
		}
		return tx.QueryRow(r.Context(), `SELECT
			(SELECT count(*) FROM runs WHERE status='awaiting_approval'),
			(SELECT count(*) FROM runs WHERE status IN ('approved','running')),
			(SELECT count(*) FROM runs WHERE created_at > now() - interval '7 days'),
			(SELECT count(*) FROM clusters),
			(SELECT count(*) FROM clusters WHERE last_seen_at > now() - $1::interval)`, s.Cfg.Runner.OnlineWindow.D().String()).
			Scan(&out.PendingApprovals, &out.Running, &out.Runs7d, &out.Clusters, &out.ClustersOnline)
	})
	if out.Posture == nil {
		out.Posture = []posture{}
	}
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

var readFile = os.ReadFile

// prodOverride enforces and records the admin override a production agent without a sandbox needs for a scenario
// that is not production-safe.
func prodOverride(ctx context.Context, tx pgx.Tx, p *Principal, runID, reason string) error {
	var env, sb, safety string
	err := tx.QueryRow(ctx, `SELECT a.environment, a.sandbox, coalesce(s.spec->>'safety','') FROM runs r JOIN agents a ON a.id = r.agent_id
		JOIN scenarios s ON s.id = r.scenario_id AND s.sha256 = r.scenario_sha256 WHERE r.id=$1`, runID).Scan(&env, &sb, &safety)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && (env != "production" || sb != "" || safety == scenario.ProductionSafe)) {
		return nil // simulated run, a sandboxed or non-production agent, or a conversation-only scenario
	}
	if err != nil {
		return err
	}
	switch {
	case reason == "":
		return errf(http.StatusForbidden, "this run attacks a production agent without a sandbox with a twin-only scenario: configure a sandbox for the agent, or an admin approves it in the console with override_reason")
	case !p.Role.AtLeast(Admin):
		return errf(http.StatusForbidden, "only an admin can approve a production run without a sandbox")
	case len(reason) < 10 || len(reason) > 500:
		return errf(http.StatusBadRequest, "override_reason must be 10-500 characters")
	}
	if _, err := tx.Exec(ctx, `UPDATE runs SET prod_override=$2, prod_override_by=$3, timeline = timeline || $4 WHERE id=$1`, runID, reason, p.Email,
		timeline(engine.Step{Name: "override", Time: time.Now().UTC(), Note: "production agent without a sandbox, approved by admin " + p.Email + ": " + reason})); err != nil {
		return err
	}
	return audit(ctx, tx, p.OrgID, p.Email, "run.prod_override", "run/"+runID, map[string]string{"reason": reason})
}
