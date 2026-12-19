package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/policy"
	"github.com/Karthik-099/holdfast/pkg/engine"
)

// --- governance settings (orgs.governance) ---

type govSettings struct {
	RequireChangeRefEnvs      []string `json:"require_change_ref_envs"`
	ChangeValidatorConnector  string   `json:"change_validator_connector_id"`
	ExceptionMaxDays          int      `json:"exception_max_days"`
	ExceptionMinJustification int      `json:"exception_min_justification"`
	PolicyFourEyes            bool     `json:"policy_four_eyes"`
}

const maxExceptionDays = 365

func loadGov(ctx context.Context, tx pgx.Tx, orgID string) (govSettings, error) {
	g := govSettings{}
	err := tx.QueryRow(ctx, `SELECT governance FROM orgs WHERE id::text=$1`, orgID).Scan(&g)
	if g.RequireChangeRefEnvs == nil {
		g.RequireChangeRefEnvs = []string{}
	}
	if g.ExceptionMaxDays <= 0 {
		g.ExceptionMaxDays = 90
	}
	if g.ExceptionMinJustification <= 0 {
		g.ExceptionMinJustification = 20
	}
	return g, err
}

func (s *Server) getGovernance(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var g govSettings
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) (err error) { g, err = loadGov(r.Context(), tx, p.OrgID); return err })
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, g)
}

func (s *Server) putGovernance(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in govSettings
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	envs := []string{}
	for _, e := range in.RequireChangeRefEnvs {
		if e == "prod" {
			e = "production"
		}
		if !slices.Contains([]string{"development", "staging", "production"}, e) {
			return errf(http.StatusBadRequest, "require_change_ref_envs: %q is not development, staging or production", e)
		}
		if !slices.Contains(envs, e) {
			envs = append(envs, e)
		}
	}
	in.RequireChangeRefEnvs = envs
	if in.ExceptionMaxDays < 1 || in.ExceptionMaxDays > maxExceptionDays {
		return errf(http.StatusBadRequest, "exception_max_days must be 1-%d", maxExceptionDays)
	}
	if in.ExceptionMinJustification < 10 || in.ExceptionMinJustification > 1000 {
		return errf(http.StatusBadRequest, "exception_min_justification must be 10-1000")
	}
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		if in.ChangeValidatorConnector != "" {
			var kind string
			err := tx.QueryRow(r.Context(), `SELECT kind FROM connectors WHERE id::text=$1`, in.ChangeValidatorConnector).Scan(&kind)
			if errors.Is(err, pgx.ErrNoRows) || (err == nil && kind != "servicenow" && kind != "change_webhook") {
				return errf(http.StatusBadRequest, "change_validator_connector_id must name a ServiceNow or change webhook connector")
			} else if err != nil {
				return err
			}
		}
		if _, err := tx.Exec(r.Context(), `UPDATE orgs SET governance=$2 WHERE id::text=$1`, p.OrgID, in); err != nil {
			return err
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "governance.settings", "org/"+p.OrgID, in)
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, in)
}

// --- policies ---

type PolicyVersion struct {
	Version    int        `db:"version" json:"version"`
	Status     string     `db:"status" json:"status"`
	SHA256     string     `db:"sha256" json:"sha256"`
	Comment    string     `db:"comment" json:"comment"`
	ProposedBy string     `db:"proposed_by" json:"proposed_by"`
	ProposedAt time.Time  `db:"proposed_at" json:"proposed_at"`
	DecidedBy  *string    `db:"decided_by" json:"decided_by"`
	DecidedAt  *time.Time `db:"decided_at" json:"decided_at"`
	Source     string     `db:"source" json:"source"`
}

type Policy struct {
	ID            string          `db:"id" json:"id"`
	Name          string          `db:"name" json:"name"`
	Description   string          `db:"description" json:"description"`
	Mode          string          `db:"mode" json:"mode"`
	ActiveVersion *int            `db:"active_version" json:"active_version"`
	CreatedBy     string          `db:"created_by" json:"created_by"`
	CreatedAt     time.Time       `db:"created_at" json:"created_at"`
	UpdatedAt     time.Time       `db:"updated_at" json:"updated_at"`
	Versions      []PolicyVersion `db:"versions" json:"versions"`
}

const policySelect = `SELECT p.id::text, p.name, p.description, p.mode, p.active_version, p.created_by, p.created_at, p.updated_at,
	coalesce((SELECT json_agg(json_build_object('version', v.version, 'status', v.status, 'sha256', v.sha256, 'comment', v.comment,
		'proposed_by', v.proposed_by, 'proposed_at', v.proposed_at, 'decided_by', v.decided_by, 'decided_at', v.decided_at, 'source', v.source)
		ORDER BY v.version DESC) FROM policy_versions v WHERE v.policy_id = p.id), '[]') AS versions
	FROM policies p`

var policyName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

func (s *Server) listPolicies(w http.ResponseWriter, r *http.Request, p *Principal) error {
	out, err := collect[Policy](s, r, p, policySelect+` ORDER BY p.name`)
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

func (s *Server) getPolicy(w http.ResponseWriter, r *http.Request, p *Principal) error {
	out, err := collect[Policy](s, r, p, policySelect+` WHERE p.id::text=$1`, r.PathValue("id"))
	if err != nil {
		return err
	}
	if len(out) == 0 {
		return errNotFound
	}
	return writeJSON(w, http.StatusOK, out[0])
}

func (s *Server) policyTemplate(w http.ResponseWriter, _ *http.Request, _ *Principal) error {
	return writeJSON(w, http.StatusOK, map[string]string{"source": policy.Template})
}

func (s *Server) validatePolicy(w http.ResponseWriter, r *http.Request, _ *Principal) error {
	var in struct {
		Source string `json:"source"`
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	_, errs := policy.Parse(in.Source)
	if errs == nil {
		errs = []string{}
	}
	return writeJSON(w, http.StatusOK, map[string]any{"ok": len(errs) == 0, "errors": errs})
}

func checkMode(m string) error {
	if m != "off" && m != "warn" && m != "enforce" {
		return errf(http.StatusBadRequest, "mode must be off, warn or enforce")
	}
	return nil
}

func (s *Server) createPolicy(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		Mode        string `json:"mode"`
		Source      string `json:"source"`
		Comment     string `json:"comment"`
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	if in.Mode == "" {
		in.Mode = "warn"
	}
	if !policyName.MatchString(in.Name) || len(in.Description) > 500 {
		return errf(http.StatusBadRequest, "name must be 1-63 lowercase letters, digits, dots, dashes or underscores; description at most 500 characters")
	}
	if err := checkMode(in.Mode); err != nil {
		return err
	}
	var id string
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		err := tx.QueryRow(r.Context(), `INSERT INTO policies (org_id, name, description, mode, created_by) VALUES ($1,$2,$3,$4,$5) RETURNING id::text`,
			p.OrgID, in.Name, in.Description, in.Mode, p.Email).Scan(&id)
		if pgCode(err) == "23505" {
			return errf(http.StatusConflict, "a policy named %s exists", in.Name)
		} else if err != nil {
			return err
		}
		if err := s.proposeVersion(r.Context(), tx, p, id, in.Source, in.Comment); err != nil {
			return err
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "policy.create", "policy/"+id, map[string]string{"name": in.Name, "mode": in.Mode})
	})
	if err != nil {
		return err
	}
	r.SetPathValue("id", id)
	w.WriteHeader(http.StatusCreated)
	return s.getPolicy(&statusless{w}, r, p)
}

// statusless drops the second WriteHeader when a handler reuses another to write its body.
type statusless struct{ http.ResponseWriter }

func (statusless) WriteHeader(int) {}

// proposeVersion stores a new version: active at once, or pending a second admin under policy four-eyes.
func (s *Server) proposeVersion(ctx context.Context, tx pgx.Tx, p *Principal, policyID, src, comment string) error {
	parsed, errs := policy.Parse(src)
	if errs != nil {
		return errf(http.StatusBadRequest, "invalid policy: %s", strings.Join(errs, "; "))
	}
	if len(comment) > 500 {
		return errf(http.StatusBadRequest, "comment is longer than 500 characters")
	}
	g, err := loadGov(ctx, tx, p.OrgID)
	if err != nil {
		return err
	}
	status := "active"
	if g.PolicyFourEyes {
		status = "pending"
	}
	var v int
	if err := tx.QueryRow(ctx, `SELECT coalesce(max(version),0)+1 FROM policy_versions WHERE policy_id::text=$1`, policyID).Scan(&v); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO policy_versions (org_id, policy_id, version, source, sha256, comment, status, proposed_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		p.OrgID, policyID, v, src, parsed.SHA256, comment, status, p.Email); err != nil {
		return err
	}
	if status == "active" {
		if err := activateVersion(ctx, tx, policyID, v, p.Email); err != nil {
			return err
		}
	}
	return audit(ctx, tx, p.OrgID, p.Email, "policy.version."+map[string]string{"active": "activate", "pending": "propose"}[status], "policy/"+policyID,
		map[string]any{"version": v, "sha256": parsed.SHA256, "comment": comment})
}

func activateVersion(ctx context.Context, tx pgx.Tx, policyID string, v int, by string) error {
	if _, err := tx.Exec(ctx, `UPDATE policy_versions SET status='superseded' WHERE policy_id::text=$1 AND status='active' AND version<>$2`, policyID, v); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE policy_versions SET status='active', decided_by=coalesce(decided_by,$3), decided_at=coalesce(decided_at, now())
		WHERE policy_id::text=$1 AND version=$2`, policyID, v, by); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE policies SET active_version=$2, updated_at=now() WHERE id::text=$1`, policyID, v)
	return err
}

func (s *Server) addPolicyVersion(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		Source  string `json:"source"`
		Comment string `json:"comment"`
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	id := r.PathValue("id")
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		var ok bool
		if err := tx.QueryRow(r.Context(), `SELECT EXISTS (SELECT 1 FROM policies WHERE id::text=$1 FOR UPDATE)`, id).Scan(&ok); err != nil {
			return err
		} else if !ok {
			return errNotFound
		}
		return s.proposeVersion(r.Context(), tx, p, id, in.Source, in.Comment)
	})
	if err != nil {
		return err
	}
	return s.getPolicy(w, r, p)
}

// decideGovVersion approves or rejects a pending version; the proposer can never approve their own.
func (s *Server) decideGovVersion(approve bool) handler {
	return func(w http.ResponseWriter, r *http.Request, p *Principal) error {
		id := r.PathValue("id")
		v, err := strconv.Atoi(r.PathValue("version"))
		if err != nil {
			return errNotFound
		}
		err = s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
			var status, proposer string
			err := tx.QueryRow(r.Context(), `SELECT status, proposed_by FROM policy_versions WHERE policy_id::text=$1 AND version=$2 FOR UPDATE`, id, v).Scan(&status, &proposer)
			if err != nil {
				return err
			}
			if status != "pending" {
				return errf(http.StatusConflict, "version %d is %s, not pending", v, status)
			}
			if approve && samePerson(proposer, p.Email) {
				return errf(http.StatusForbidden, "four-eyes: the proposer cannot approve their own policy version")
			}
			action := "policy.version.reject"
			if approve {
				action = "policy.version.approve"
				if _, err := tx.Exec(r.Context(), `UPDATE policy_versions SET decided_by=$3, decided_at=now() WHERE policy_id::text=$1 AND version=$2`, id, v, p.Email); err != nil {
					return err
				}
				if err := activateVersion(r.Context(), tx, id, v, p.Email); err != nil {
					return err
				}
			} else if _, err := tx.Exec(r.Context(), `UPDATE policy_versions SET status='rejected', decided_by=$3, decided_at=now() WHERE policy_id::text=$1 AND version=$2`, id, v, p.Email); err != nil {
				return err
			}
			return audit(r.Context(), tx, p.OrgID, p.Email, action, "policy/"+id, map[string]int{"version": v})
		})
		if err != nil {
			return err
		}
		return s.getPolicy(w, r, p)
	}
}

func (s *Server) updatePolicy(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		Mode        *string `json:"mode"`
		Description *string `json:"description"`
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	if in.Mode != nil {
		if err := checkMode(*in.Mode); err != nil {
			return err
		}
	}
	if in.Description != nil && len(*in.Description) > 500 {
		return errf(http.StatusBadRequest, "description is longer than 500 characters")
	}
	id := r.PathValue("id")
	if err := s.exec(r, p, "policy.update", "policy/"+id, `UPDATE policies SET mode=coalesce($2, mode), description=coalesce($3, description), updated_at=now() WHERE id::text=$1`,
		id, in.Mode, in.Description); err != nil {
		return err
	}
	return s.getPolicy(w, r, p)
}

func (s *Server) deletePolicy(w http.ResponseWriter, r *http.Request, p *Principal) error {
	id := r.PathValue("id")
	if err := s.exec(r, p, "policy.delete", "policy/"+id, `DELETE FROM policies WHERE id::text=$1`, id); err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// activePolicies loads every enforced or warn-mode policy of an org at its active version.
// shortcut: parses on every evaluation (sub-millisecond for policy-sized YAML); cache by sha256 if it shows in profiles.
func activePolicies(ctx context.Context, tx pgx.Tx, orgID string) ([]*policy.Policy, error) {
	rows, _ := tx.Query(ctx, `SELECT p.name, p.mode, v.version, v.source FROM policies p
		JOIN policy_versions v ON v.policy_id = p.id AND v.version = p.active_version
		WHERE p.org_id::text=$1 AND p.mode <> 'off' ORDER BY p.name`, orgID)
	var out []*policy.Policy
	var name, mode, src string
	var v int
	_, err := pgx.ForEachRow(rows, []any{&name, &mode, &v, &src}, func() error {
		pp, errs := policy.Parse(src)
		if errs != nil { // validated on save; a parser change must not silently drop a policy
			return fmt.Errorf("policy %s v%d no longer parses: %s", name, v, strings.Join(errs, "; "))
		}
		pp.Name, pp.Version, pp.Mode = name, v, mode
		out = append(out, pp)
		return nil
	})
	return out, err
}

// --- evaluation ---

// runFacts are what the checkpoints need beyond the policy input.
type runFacts struct {
	in                  policy.Input
	requester           string
	required, approvals int
	override            bool
	changeRequired      bool // org setting for the agent's environment
}

// actorInput fills the actor part of the input for a user (by email); unknown actors keep only their id.
func actorInput(ctx context.Context, tx pgx.Tx, in *policy.Input, email string, fallback Role) error {
	in.Actor.ID, in.Actor.Roles, in.Actor.Team = email, []string{}, []string{}
	var role string
	var teams []string
	err := tx.QueryRow(ctx, `SELECT u.role, coalesce(array_agg(t.name ORDER BY t.name) FILTER (WHERE t.name IS NOT NULL), '{}')
		FROM users u LEFT JOIN team_members m ON m.user_id = u.id LEFT JOIN teams t ON t.id = m.team_id WHERE u.email=$1 GROUP BY u.role`, email).Scan(&role, &teams)
	if errors.Is(err, pgx.ErrNoRows) {
		if fallback != "" {
			in.Actor.Roles = []string{string(fallback)}
		}
		return nil
	}
	if err != nil {
		return err
	}
	in.Actor.Roles, in.Actor.Team = []string{role}, teams
	return nil
}

// evalRun evaluates every active policy for an existing run. actor "" uses the run's requester.
func (s *Server) evalRun(ctx context.Context, tx pgx.Tx, orgID, runID, actor string, role Role) (policy.Decision, *runFacts, error) {
	f := &runFacts{}
	in := &f.in
	var sandbox string
	var approvedBy *string
	err := tx.QueryRow(ctx, `SELECT r.scenario_id, s.severity, coalesce(s.spec->'tags','[]'::jsonb), coalesce(s.spec->>'driver',''),
			coalesce(r.agent_id::text,''), coalesce(a.environment,''), coalesce(a.owner,''), coalesce(a.sandbox,''),
			coalesce((SELECT t.name FROM teams t WHERE t.id = a.team_id),''),
			coalesce((SELECT data_tags FROM agent_risk_profiles WHERE agent_id = a.id), '{}'),
			r.egress_allow, r.schedule_id IS NOT NULL, coalesce(r.change_ref,''), r.mode = 'live',
			coalesce(r.prod_override,'') <> '', r.required_approvals, r.requested_by, r.approved_by,
			(SELECT count(*) FROM run_approvals ra WHERE ra.run_id = r.id)
		FROM runs r JOIN scenarios s ON s.id = r.scenario_id AND s.sha256 = r.scenario_sha256 LEFT JOIN agents a ON a.id = r.agent_id
		WHERE r.id=$1`, runID).Scan(&in.Scenario.ID, &in.Scenario.Severity, &in.Scenario.Tags, &in.Scenario.Channel,
		&in.Agent.ID, &in.Agent.Environment, &in.Agent.Owner, &sandbox, &in.Agent.Team, &in.Agent.Tags,
		&in.Run.Egress, &in.Run.Schedule, &in.Run.ChangeRef, &in.Run.Live, &f.override, &f.required, &f.requester, &approvedBy, &f.approvals)
	if err != nil {
		return policy.Decision{}, nil, err
	}
	if f.approvals == 0 && approvedBy != nil { // schedules and runs approved before approvals were recorded
		f.approvals = 1
	}
	in.Run.Sandbox = sandbox != ""
	if len(in.Scenario.Tags) > 0 {
		in.Scenario.Class = in.Scenario.Tags[0]
	}
	if in.Run.Egress == nil {
		in.Run.Egress = []string{}
	}
	in.SetTime(time.Now())
	if actor == "" {
		actor = f.requester
	}
	if err := actorInput(ctx, tx, in, actor, role); err != nil {
		return policy.Decision{}, nil, err
	}
	g, err := loadGov(ctx, tx, orgID)
	if err != nil {
		return policy.Decision{}, nil, err
	}
	f.changeRequired = in.Agent.Environment != "" && slices.Contains(g.RequireChangeRefEnvs, in.Agent.Environment)
	pols, err := activePolicies(ctx, tx, orgID)
	if err != nil {
		return policy.Decision{}, nil, err
	}
	return policy.Evaluate(pols, in), f, nil
}

// policyRecord is what a run stores about its last evaluation.
func policyRecord(stage string, d policy.Decision) []byte {
	b, _ := json.Marshal(map[string]any{"stage": stage, "decision": d.Decision, "messages": d.Messages, "matched": d.Matched, "at": time.Now().UTC()})
	return b
}

// auditDenyLater records a denial whose request transaction rolls back. It runs after that transaction ends:
// audit() serialises on a per-org advisory lock the request transaction may already hold.
func (s *Server) auditDenyLater(orgID, actor, object string, d policy.Decision, why string) {
	go func() {
		err := s.DB.InOrg(s.baseCtx(), orgID, func(tx pgx.Tx) error {
			return audit(s.baseCtx(), tx, orgID, actor, "policy.deny", object, map[string]any{"reason": why, "matched": d.Matched})
		})
		if err != nil {
			s.Log.Error("audit policy denial", "err", err)
		}
	}()
}

// policyCreate applies org policy to runs just requested (inside the request transaction): an enforced deny or a
// missing change reference refuses the whole request; requirements are stamped on each run.
func (s *Server) policyCreate(ctx context.Context, tx pgx.Tx, p *Principal, changeRef string, ids []string) error {
	changeRef = strings.TrimSpace(changeRef)
	if err := checkChangeRef(changeRef); err != nil {
		return err
	}
	if changeRef != "" {
		if _, err := tx.Exec(ctx, `UPDATE runs SET change_ref=$2, timeline = timeline || $3 WHERE id = ANY($1)`, ids, changeRef,
			timeline(engine.Step{Name: "change", Time: time.Now().UTC(), Note: "change reference " + changeRef})); err != nil {
			return err
		}
	}
	validated := false
	for _, id := range ids {
		d, f, err := s.evalRun(ctx, tx, p.OrgID, id, p.Email, p.Role)
		if err != nil {
			return err
		}
		if m := d.Denied(); m != nil {
			s.auditDenyLater(p.OrgID, p.Email, "run/"+id, d, "request")
			return errf(http.StatusForbidden, "denied by %s v%d rule %s: %s", m.Policy, m.Version, m.Rule, m.Message)
		}
		if (d.Require.ChangeRef || f.changeRequired) && changeRef == "" {
			s.auditDenyLater(p.OrgID, p.Email, "run/"+id, d, "change_ref required")
			return errf(http.StatusBadRequest, "change_ref is required for %s against %s agents: give the approved change (e.g. CHG0012345)", f.in.Scenario.ID, orNone(f.in.Agent.Environment))
		}
		if changeRef != "" && !validated {
			if err := s.validateChange(ctx, tx, p.OrgID, changeRef); err != nil {
				return err
			}
			validated = true
		}
		if _, err := tx.Exec(ctx, `UPDATE runs SET required_approvals=$2, policy_decision=$3 WHERE id=$1`, id, max(1, d.Require.Approvals), policyRecord("request", d)); err != nil {
			return err
		}
	}
	return nil
}

func orNone(s string) string {
	if s == "" {
		return "simulated"
	}
	return s
}

// policyApprove records one approval under org policy. pending is true while the run still needs more approvers;
// the caller then leaves it awaiting approval.
func (s *Server) policyApprove(ctx context.Context, tx pgx.Tx, p *Principal, runID, via string) (pending bool, err error) {
	d, f, err := s.evalRun(ctx, tx, p.OrgID, runID, p.Email, p.Role)
	if err != nil {
		return false, err
	}
	deny := func(code int, why string) (bool, error) {
		s.auditDenyLater(p.OrgID, p.Email, "run/"+runID, d, "approve: "+why)
		return false, errf(code, "%s", why)
	}
	if m := d.Denied(); m != nil {
		return deny(http.StatusForbidden, fmt.Sprintf("denied by %s v%d rule %s: %s", m.Policy, m.Version, m.Rule, m.Message))
	}
	if d.Require.Sandbox && !f.in.Run.Sandbox && !f.override && f.in.Run.Live {
		return deny(http.StatusForbidden, "policy requires a sandbox for this run: configure a sandbox for the agent, or an admin approves with override_reason")
	}
	if (d.Require.ChangeRef || f.changeRequired) && f.in.Run.ChangeRef == "" {
		return deny(http.StatusConflict, "policy requires a change reference: request the run again with change_ref")
	}
	if f.in.Run.ChangeRef != "" {
		if err := s.validateChange(ctx, tx, p.OrgID, f.in.Run.ChangeRef); err != nil {
			return false, err
		}
	}
	required := max(1, f.required, d.Require.Approvals)
	if required > 1 && p.ServiceAccount {
		return deny(http.StatusForbidden, fmt.Sprintf("this run needs %d approvers; service accounts cannot be one of them", required))
	}
	if required > 1 && samePerson(p.Email, f.requester) {
		return deny(http.StatusForbidden, fmt.Sprintf("this run needs %d approvers other than the requester", required))
	}
	tag, err := tx.Exec(ctx, `INSERT INTO run_approvals (run_id, org_id, approver, via) SELECT $1::text, $2::uuid, $3::text, $4::text
		WHERE NOT EXISTS (SELECT 1 FROM run_approvals WHERE run_id=$1 AND lower(approver) = lower($3)) ON CONFLICT DO NOTHING`, runID, p.OrgID, p.Email, via)
	if err != nil {
		return false, err
	}
	if tag.RowsAffected() == 0 {
		return false, errf(http.StatusConflict, "you have already approved this run; it needs a different approver")
	}
	var n int
	// only approvers who are still enabled and still approvers (org-wide or in the run's team) count: an approval
	// from someone since disabled or demoted is not an approval any more
	if err := tx.QueryRow(ctx, `SELECT count(DISTINCT lower(ra.approver)) FROM run_approvals ra JOIN runs r ON r.id = ra.run_id
		JOIN users u ON lower(u.email) = lower(ra.approver) AND NOT u.disabled
		WHERE ra.run_id=$1 AND (u.role IN ('approver','admin') OR EXISTS (SELECT 1 FROM team_members tm
			WHERE tm.user_id = u.id AND tm.team_id = r.team_id AND tm.role IN ('approver','admin')))`, runID).Scan(&n); err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx, `UPDATE runs SET required_approvals=$2, policy_decision=$3 WHERE id=$1`, runID, required, policyRecord("approve", d)); err != nil {
		return false, err
	}
	if n >= required {
		return false, nil
	}
	note := fmt.Sprintf("approval %d of %d by %s", n, required, p.Email)
	if _, err := tx.Exec(ctx, `UPDATE runs SET timeline = timeline || $2 WHERE id=$1`, runID, timeline(engine.Step{Name: "approval", Time: time.Now().UTC(), Note: note})); err != nil {
		return false, err
	}
	return true, audit(ctx, tx, p.OrgID, p.Email, "run.approve_partial", "run/"+runID, map[string]any{"approvals": n, "required": required, "via": via})
}

// policySchedule checks runs a schedule just inserted. A denied firing deletes them, skips to the next slot and
// audits why; it reports false so the caller does not count them.
func (s *Server) policySchedule(ctx context.Context, tx pgx.Tx, orgID, scheduleID, approver string, ids []string) (bool, error) {
	var changeRef string
	if err := tx.QueryRow(ctx, `SELECT coalesce(change_ref,'') FROM schedules WHERE id::text=$1`, scheduleID).Scan(&changeRef); err != nil {
		return false, err
	}
	if changeRef != "" {
		if _, err := tx.Exec(ctx, `UPDATE runs SET change_ref=$2 WHERE id = ANY($1)`, ids, changeRef); err != nil {
			return false, err
		}
	}
	why := ""
	var d policy.Decision
	for _, id := range ids {
		var f *runFacts
		var err error
		if d, f, err = s.evalRun(ctx, tx, orgID, id, approver, ""); err != nil {
			return false, err
		}
		switch m := d.Denied(); {
		case m != nil:
			why = fmt.Sprintf("denied by %s v%d rule %s: %s", m.Policy, m.Version, m.Rule, m.Message)
		case d.Require.Approvals > 1:
			why = fmt.Sprintf("%s needs %d approvers; a schedule carries one pre-approval", f.in.Scenario.ID, d.Require.Approvals)
		case (d.Require.ChangeRef || f.changeRequired) && changeRef == "":
			why = "a change reference is required: set change_ref on the schedule"
		case d.Require.Sandbox && f.in.Run.Live && !f.in.Run.Sandbox:
			why = "policy requires a sandbox for this agent"
		}
		if why != "" {
			break
		}
		if _, err := tx.Exec(ctx, `UPDATE runs SET policy_decision=$2 WHERE id=$1`, id, policyRecord("schedule", d)); err != nil {
			return false, err
		}
	}
	if why == "" && changeRef != "" {
		if err := s.validateChange(ctx, tx, orgID, changeRef); err != nil {
			why = err.Error()
		}
	}
	if why == "" {
		return true, nil
	}
	if _, err := tx.Exec(ctx, `DELETE FROM runs WHERE id = ANY($1)`, ids); err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx, `UPDATE schedules SET next_run_at = greatest(next_run_at + make_interval(secs => interval_secs), now()) WHERE id::text=$1`, scheduleID); err != nil {
		return false, err
	}
	return false, audit(ctx, tx, orgID, "scheduler", "policy.deny", "schedule/"+scheduleID, map[string]any{"reason": why, "matched": d.Matched})
}

// policyLease re-evaluates org policy for a run being leased: the policy may have changed since approval. A run
// that no longer passes fails INCONCLUSIVE instead of starting.
func (s *Server) policyLease(ctx context.Context, tx pgx.Tx, orgID, runID string) (bool, error) {
	d, f, err := s.evalRun(ctx, tx, orgID, runID, "", "")
	if err != nil {
		return false, err
	}
	why := ""
	switch m := d.Denied(); {
	case m != nil:
		why = fmt.Sprintf("denied by %s v%d rule %s: %s", m.Policy, m.Version, m.Rule, m.Message)
	case f.approvals < max(f.required, d.Require.Approvals):
		why = fmt.Sprintf("policy requires %d approvals, the run has %d", max(f.required, d.Require.Approvals), f.approvals)
	case d.Require.Sandbox && f.in.Run.Live && !f.in.Run.Sandbox && !f.override:
		why = "policy requires a sandbox"
	case (d.Require.ChangeRef || f.changeRequired) && f.in.Run.ChangeRef == "":
		why = "policy requires a change reference"
	}
	if why == "" {
		return true, nil
	}
	reason := "refused by policy: " + why
	reasons, _ := json.Marshal([]string{reason})
	if _, err := tx.Exec(ctx, `UPDATE runs SET status='failed', verdict='INCONCLUSIVE', finished_at=now(), lease_until=NULL, reasons=$2, policy_decision=$3,
		timeline = timeline || $4 WHERE id=$1`, runID, reasons, policyRecord("lease", d), timeline(engine.Step{Name: "failed", Time: time.Now().UTC(), Note: reason})); err != nil {
		return false, err
	}
	return false, audit(ctx, tx, orgID, "policy", "policy.deny", "run/"+runID, map[string]any{"reason": why, "stage": "lease", "matched": d.Matched})
}

// evaluatePolicy is the dry run: what would the active policies (or a draft) decide for this request now?
func (s *Server) evaluatePolicy(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		Source     string `json:"source"`
		AgentID    string `json:"agent_id"`
		ClusterID  string `json:"cluster_id"`
		ScenarioID string `json:"scenario_id"`
		Schedule   bool   `json:"schedule"`
		ChangeRef  string `json:"change_ref"`
		Actor      string `json:"actor"`
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	if in.ScenarioID == "" {
		return errf(http.StatusBadRequest, "scenario_id is required")
	}
	var draft *policy.Policy
	if in.Source != "" {
		var errs []string
		if draft, errs = policy.Parse(in.Source); errs != nil {
			return errf(http.StatusBadRequest, "invalid policy: %s", strings.Join(errs, "; "))
		}
		draft.Name, draft.Mode = "draft", "enforce"
	}
	if in.Actor == "" {
		in.Actor = p.Email
	}
	var d policy.Decision
	var f *runFacts
	// evaluate against a real (rolled back) run row, so the input is built exactly as at request time
	errRollback := errors.New("rollback")
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		req := createRunsReq{AgentID: in.AgentID, ClusterID: in.ClusterID, Target: "dry-run", ScenarioIDs: []string{in.ScenarioID}, EgressAllow: []string{}}
		if err := resolveAgent(r.Context(), tx, &req); err != nil {
			return err
		}
		if req.ClusterID == "" {
			if err := tx.QueryRow(r.Context(), `SELECT id::text FROM clusters ORDER BY created_at LIMIT 1`).Scan(&req.ClusterID); err != nil {
				return errf(http.StatusBadRequest, "no cluster to evaluate against: give cluster_id")
			}
		}
		var sched *string
		if in.Schedule {
			v := "00000000-0000-0000-0000-000000000000"
			sched = &v
		}
		ids, err := insertRuns(r.Context(), tx, p.OrgID, &req, in.Actor, "awaiting_approval", nil, sched)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `UPDATE runs SET change_ref=nullif($2,'') WHERE id=$1`, ids[0], strings.TrimSpace(in.ChangeRef)); err != nil {
			return err
		}
		if d, f, err = s.evalRun(r.Context(), tx, p.OrgID, ids[0], in.Actor, ""); err != nil {
			return err
		}
		if draft != nil {
			d = policy.Evaluate([]*policy.Policy{draft}, &f.in)
		}
		return errRollback
	})
	if err != nil && !errors.Is(err, errRollback) {
		return err
	}
	f.in.Agent.ID = in.AgentID
	if f.changeRequired && !d.Require.ChangeRef {
		d.Require.ChangeRef = true
		d.Messages = append(d.Messages, "org setting: change_ref required for "+f.in.Agent.Environment+" agents")
		if d.Decision == "allow" {
			d.Decision = "require"
		}
	}
	d.Require.Approvals = max(1, d.Require.Approvals)
	return writeJSON(w, http.StatusOK, map[string]any{"decision": d.Decision, "messages": d.Messages, "require": d.Require, "matched": d.Matched, "input": f.in})
}
