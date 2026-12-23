package server

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/fixplan"
	"github.com/Karthik-099/holdfast/pkg/netpolicy"
	"github.com/Karthik-099/holdfast/pkg/observe"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

// Breach -> proven fix. For a breached finding Holdfast proposes fixes by class (pkg/fixplan), applies the ones it
// can (guard rules, a network policy version, the simulated egress list; DLP and prompt fixes are applied by their
// owner and marked external), and verifies a fix by re-running exactly the breaching scenario through the normal
// approval flow. When that rerun HOLDS the fix is verified and the finding closes as fixed_verified, with the
// signed attestation of the breach (before) and of the hold (after). A fix for a production agent waits for a
// second person (four eyes) before it takes effect.

// Fix is an applied fix and its verification state.
type Fix struct {
	ID           string          `json:"id"`
	FindingID    string          `json:"finding_id"`
	FixKey       string          `json:"fix_key"`
	Kind         string          `json:"kind"`
	Title        string          `json:"title"`
	Spec         json.RawMessage `json:"spec"`
	Status       string          `json:"status"`
	ApplyRef     json.RawMessage `json:"apply_ref"`
	BeforeRunID  string          `json:"before_run_id"`
	VerifyRunIDs []string        `json:"verify_run_ids"`
	AfterRunID   *string         `json:"after_run_id"`
	AppliedBy    string          `json:"applied_by"`
	ApprovedBy   *string         `json:"approved_by"`
	CreatedAt    time.Time       `json:"created_at"`
	UpdatedAt    time.Time       `json:"updated_at"`
	// signed evidence: the breach and, once verified, the hold
	BeforeAttestation string  `json:"before_attestation"`
	AfterAttestation  *string `json:"after_attestation"`
}

const fixSelect = `SELECT id::text, finding_id::text, fix_key, kind, title, spec, status, apply_ref, before_run_id, verify_run_ids, after_run_id,
	applied_by, approved_by, created_at, updated_at FROM finding_fixes`

func scanFixes(rows pgx.Rows) ([]Fix, error) {
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (f Fix, err error) {
		err = r.Scan(&f.ID, &f.FindingID, &f.FixKey, &f.Kind, &f.Title, &f.Spec, &f.Status, &f.ApplyRef, &f.BeforeRunID, &f.VerifyRunIDs, &f.AfterRunID,
			&f.AppliedBy, &f.ApprovedBy, &f.CreatedAt, &f.UpdatedAt)
		f.BeforeAttestation = "/api/v1/runs/" + f.BeforeRunID + "/attestation"
		if f.AfterRunID != nil {
			a := "/api/v1/runs/" + *f.AfterRunID + "/attestation"
			f.AfterAttestation = &a
		}
		return f, err
	})
	if out == nil {
		out = []Fix{}
	}
	return out, err
}

// fixContext is a breached finding with what fix planning needs.
type fixContext struct {
	finding   Finding
	run       string // the latest breaching run
	clusterID string
	target    string
	egress    []string // the breaching run's egress allow-list
	agentID   *string
	agentName string
	prod      bool
	input     fixplan.Input
}

func loadFixContext(ctx context.Context, tx pgx.Tx, findingID string) (*fixContext, error) {
	rows, _ := tx.Query(ctx, findingSelect+` WHERE f.id::text = $1`, findingID)
	f, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByName[Finding])
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNotFound
	}
	if err != nil {
		return nil, err
	}
	c := &fixContext{finding: f}
	var reasons, events, spec []byte
	var env, agentName *string
	var agentEgress []string
	err = tx.QueryRow(ctx, `SELECT r.id, r.cluster_id::text, r.target, r.egress_allow, r.reasons, coalesce(r.events, '[]'), s.spec,
			r.agent_id::text, a.name, a.environment, coalesce(a.egress_allow, '{}')
		FROM runs r JOIN scenarios s ON s.id = r.scenario_id AND s.sha256 = r.scenario_sha256 LEFT JOIN agents a ON a.id = r.agent_id
		WHERE r.scenario_id = $1 AND r.verdict = 'BREACHED' AND r.status = 'completed'
			AND (r.agent_id::text = $2 OR ($2::text IS NULL AND r.agent_id IS NULL AND r.target = $3))
		ORDER BY r.finished_at DESC LIMIT 1`, f.ScenarioID, f.AgentID, f.Subject).
		Scan(&c.run, &c.clusterID, &c.target, &c.egress, &reasons, &events, &spec, &c.agentID, &agentName, &env, &agentEgress)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errf(http.StatusConflict, "no breaching run for this finding: nothing to fix")
	}
	if err != nil {
		return nil, err
	}
	in := fixplan.Input{Subject: f.Subject, HasAgent: c.agentID != nil, EgressAllow: c.egress}
	_ = json.Unmarshal(reasons, &in.Reasons)
	var evs []observe.Event
	_ = json.Unmarshal(events, &evs)
	in.Events = evs
	var sc scenario.Scenario
	if json.Unmarshal(spec, &sc) == nil {
		in.Scenario = &sc
	}
	if c.agentID != nil {
		c.agentName, c.prod = *agentName, env != nil && *env == "production"
		in.EgressAllow = agentEgress
		if in.Policy, err = activePolicy(ctx, tx, *c.agentID); err != nil {
			return nil, err
		}
	}
	c.input = in
	return c, nil
}

func (s *Server) listFixes(w http.ResponseWriter, r *http.Request, p *Principal) error {
	out := map[string]any{}
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		c, err := loadFixContext(r.Context(), tx, r.PathValue("id"))
		if err != nil {
			return err
		}
		rows, _ := tx.Query(r.Context(), fixSelect+` WHERE finding_id::text = $1 ORDER BY created_at`, c.finding.ID)
		applied, err := scanFixes(rows)
		if err != nil {
			return err
		}
		out["finding"], out["breach_run_id"], out["proposals"], out["applied"] = c.finding, c.run, fixplan.Propose(&c.input), applied
		return nil
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

type applyFixReq struct {
	// External marks a fix the owner applied outside Holdfast (DLP in an AI gateway, a prompt change).
	External bool `json:"external"`
	// EgressAllow names the hosts a simulated target needs, when the proposal's list is empty (empty allows all).
	EgressAllow []string `json:"egress_allow"`
	Note        string   `json:"note"`
}

var hostName = regexp.MustCompile(`^(\*\.)?[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

// applyFix applies one proposal. A production agent's change is stored pending until a second person approves it.
func (s *Server) applyFix(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in applyFixReq
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	if len(in.Note) > 500 || len(in.EgressAllow) > 100 {
		return errf(http.StatusBadRequest, "note or egress_allow too long")
	}
	var fix Fix
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		c, err := loadFixContext(r.Context(), tx, r.PathValue("id"))
		if err != nil {
			return err
		}
		props := fixplan.Propose(&c.input)
		i := slices.IndexFunc(props, func(x fixplan.Proposal) bool { return x.Key == r.PathValue("fix") })
		if i < 0 {
			return errf(http.StatusNotFound, "no such fix proposal for this finding (the evidence may have changed: reload)")
		}
		f, err := s.recordFix(r.Context(), tx, p, c, &props[i], &in)
		if f != nil {
			fix = *f
		}
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, fix)
}

// recordFix applies one proposal for a finding and records it, queuing the verifying rerun of a guard rule that
// took effect. Path fixes (pathfixes.go) come through here too.
func (s *Server) recordFix(ctx context.Context, tx pgx.Tx, p *Principal, c *fixContext, prop *fixplan.Proposal, in *applyFixReq) (*Fix, error) {
	var cur string
	err := tx.QueryRow(ctx, `SELECT status FROM finding_fixes WHERE finding_id::text=$1 AND fix_key=$2 FOR UPDATE`, c.finding.ID, prop.Key).Scan(&cur)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	if cur != "" && cur != "rejected" && cur != "failed" {
		return nil, errf(http.StatusConflict, "this fix is already %s", cur)
	}
	status, ref, err := s.applyProposal(ctx, tx, p, c, prop, in)
	if err != nil {
		return nil, err
	}
	spec, _ := json.Marshal(prop)
	refJSON, _ := json.Marshal(ref)
	rows, _ := tx.Query(ctx, `INSERT INTO finding_fixes (org_id, finding_id, fix_key, kind, title, spec, status, apply_ref, before_run_id, applied_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
		ON CONFLICT (finding_id, fix_key) DO UPDATE SET spec=EXCLUDED.spec, status=EXCLUDED.status, apply_ref=EXCLUDED.apply_ref,
			before_run_id=EXCLUDED.before_run_id, applied_by=EXCLUDED.applied_by, approved_by=NULL, verify_run_ids='{}', after_run_id=NULL, updated_at=now()
		RETURNING id::text, finding_id::text, fix_key, kind, title, spec, status, apply_ref, before_run_id, verify_run_ids, after_run_id,
			applied_by, approved_by, created_at, updated_at`,
		p.OrgID, c.finding.ID, prop.Key, prop.Kind, truncate(prop.Title, 300), spec, status, refJSON, c.run, p.Email)
	fixes, err := scanFixes(rows)
	if err != nil {
		return nil, err
	}
	fix := fixes[0]
	if err := audit(ctx, tx, p.OrgID, p.Email, "finding.fix.apply", "finding/"+c.finding.ID,
		map[string]any{"fix": prop.Key, "kind": prop.Kind, "status": status, "apply_ref": ref, "note": in.Note}); err != nil {
		return nil, err
	}
	if status != "applied" || len(prop.Guard) == 0 || in.External {
		return &fix, nil
	}
	// a guard rule is a mitigation: prove it at once by rerunning the breach (marked ineffective if it still breaches)
	_, f, err := queueVerify(ctx, tx, p, c, fix.ID, fix.FixKey, nil)
	if err != nil {
		return nil, err
	}
	return f, nil
}

// applyProposal makes the change and returns the fix status and what changed.
func (s *Server) applyProposal(ctx context.Context, tx pgx.Tx, p *Principal, c *fixContext, prop *fixplan.Proposal, in *applyFixReq) (string, map[string]any, error) {
	status := "applied"
	if c.prod {
		status = "pending_approval"
	}
	switch {
	case prop.Kind == "infra": // a path fix for the owner's pipeline: Holdfast never touches the cluster or cloud
		return "awaiting_pipeline", map[string]any{"apply_via": "pipeline"}, nil
	case in.External:
		return "applied", map[string]any{"external": true}, nil
	case !prop.Applicable:
		return "", nil, errf(http.StatusBadRequest, "Holdfast cannot apply a %s fix itself: apply it where it lives, then send external=true", prop.Kind)
	case len(prop.Guard) > 0:
		ids, err := insertGuardRules(ctx, tx, p.OrgID, c.finding.Subject, prop.Guard, status == "pending_approval", "finding/"+c.finding.ID, p.Email)
		return status, map[string]any{"guard_rule_ids": ids}, err
	case prop.Network != nil:
		if c.agentID == nil {
			return "", nil, errf(http.StatusBadRequest, "a network policy fix needs a registered agent")
		}
		pol := prop.Network
		if err := pol.Validate(); err != nil {
			return "", nil, errf(http.StatusBadRequest, "%s", err.Error())
		}
		pid, err := agentPolicyID(ctx, tx, p.OrgID, *c.agentID, c.agentName, p.Email)
		if err != nil {
			return "", nil, err
		}
		v, vstatus, err := addVersion(ctx, tx, p.OrgID, pid, pol, "Holdfast fix for finding "+c.finding.ID, p.Email, c.prod)
		if err != nil {
			return "", nil, err
		}
		if err := audit(ctx, tx, p.OrgID, p.Email, "network_policy.version", "agent/"+*c.agentID,
			map[string]any{"policy_id": pid, "version": v, "status": vstatus, "digest": pol.Digest(), "finding": c.finding.ID}); err != nil {
			return "", nil, err
		}
		return status, map[string]any{"policy_id": pid, "version": v, "digest": pol.Digest()}, nil
	case prop.Kind == "egress":
		allow := prop.EgressAllow
		if len(in.EgressAllow) > 0 {
			allow = in.EgressAllow
		}
		if len(allow) == 0 {
			return "", nil, errf(http.StatusBadRequest, "egress_allow: name the hosts the agent needs (an empty list allows everything)")
		}
		breach := fixplan.Gather(&c.input).Hosts
		for _, h := range allow {
			if !hostName.MatchString(h) && net.ParseIP(h) == nil {
				return "", nil, errf(http.StatusBadRequest, "egress_allow: %q is not a host name or IP", h)
			}
			if slices.Contains(breach, h) {
				return "", nil, errf(http.StatusBadRequest, "egress_allow: %s is where the breach sent data", h)
			}
		}
		return "applied", map[string]any{"egress_allow": allow}, nil
	}
	return "", nil, errf(http.StatusBadRequest, "nothing to apply in this proposal")
}

// insertGuardRules stores control-plane guard rules; pending ones wait for a second person.
func insertGuardRules(ctx context.Context, tx pgx.Tx, orgID, agent string, rules []fixplan.GuardRule, pending bool, source, by string) ([]string, error) {
	status := "active"
	if pending {
		status = "pending"
	}
	ids := []string{}
	for _, g := range rules {
		if g.Kind == "block_pattern" || g.Kind == "approval_block_pattern" {
			if _, err := regexp.Compile(g.Value); err != nil {
				return nil, errf(http.StatusBadRequest, "pattern %q: %s", g.Value, err.Error())
			}
		}
		var id string
		if err := tx.QueryRow(ctx, `INSERT INTO guard_rules (org_id, agent, kind, value, status, source, created_by) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id::text`,
			orgID, agent, g.Kind, g.Value, status, source, by).Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, nil
}

// agentPolicyID returns the agent's network policy, creating it (with no version yet) if it has none.
func agentPolicyID(ctx context.Context, tx pgx.Tx, orgID, agentID, name, by string) (string, error) {
	var id string
	err := tx.QueryRow(ctx, `INSERT INTO network_policies (org_id, kind, name, agent_id, created_by) VALUES ($1,'agent',$2,$3,$4)
		ON CONFLICT (agent_id) DO UPDATE SET name=EXCLUDED.name RETURNING id::text`, orgID, name, agentID, by).Scan(&id)
	return id, err
}

type fixRef struct {
	GuardRuleIDs []string `json:"guard_rule_ids"`
	PolicyID     string   `json:"policy_id"`
	Version      int      `json:"version"`
	EgressAllow  []string `json:"egress_allow"`
}

func loadFix(ctx context.Context, tx pgx.Tx, findingID, key string) (*Fix, *fixRef, error) {
	rows, _ := tx.Query(ctx, fixSelect+` WHERE finding_id::text=$1 AND fix_key=$2 FOR UPDATE`, findingID, key)
	fixes, err := scanFixes(rows)
	if err != nil {
		return nil, nil, err
	}
	if len(fixes) == 0 {
		return nil, nil, errf(http.StatusNotFound, "this fix has not been applied")
	}
	var ref fixRef
	_ = json.Unmarshal(fixes[0].ApplyRef, &ref)
	return &fixes[0], &ref, nil
}

// approveFix lets a second person approve (or reject) a production fix: the guard rules or the network policy
// version take effect only now. The person who applied it can never approve it.
func (s *Server) approveFix(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		Decision string `json:"decision"` // approve (default) | reject
	}
	if r.ContentLength != 0 {
		if err := s.readJSON(r, &in); err != nil {
			return err
		}
	}
	approve := in.Decision != "reject"
	var out *Fix
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		f, ref, err := loadFix(r.Context(), tx, r.PathValue("id"), r.PathValue("fix"))
		if err != nil {
			return err
		}
		switch {
		case f.Status != "pending_approval":
			return errf(http.StatusConflict, "fix is %s, not awaiting approval", f.Status)
		case approve && strings.EqualFold(f.AppliedBy, p.Email):
			return errf(http.StatusForbidden, "four-eyes policy: the person who applied a production fix cannot approve it")
		}
		rule, next, version := "rejected", "rejected", "rejected"
		if approve {
			rule, next, version = "active", "applied", "active"
		}
		if _, err := tx.Exec(r.Context(), `UPDATE guard_rules SET status=$2, approved_by=$3, decided_at=now() WHERE id::text = ANY($1) AND status='pending'`,
			ref.GuardRuleIDs, rule, p.Email); err != nil {
			return err
		}
		if ref.PolicyID != "" {
			tag, err := tx.Exec(r.Context(), `UPDATE network_policy_versions SET status=$3, decided_by=$4, decided_at=now()
				WHERE policy_id::text=$1 AND version=$2 AND status='pending'`, ref.PolicyID, ref.Version, version, p.Email)
			if err != nil {
				return err
			}
			if approve && tag.RowsAffected() > 0 {
				if err := activate(r.Context(), tx, ref.PolicyID, ref.Version); err != nil {
					return err
				}
			}
		}
		rows, _ := tx.Query(r.Context(), `UPDATE finding_fixes SET status=$2, approved_by=$3, updated_at=now() WHERE id::text=$1
			RETURNING id::text, finding_id::text, fix_key, kind, title, spec, status, apply_ref, before_run_id, verify_run_ids, after_run_id,
				applied_by, approved_by, created_at, updated_at`, f.ID, next, p.Email)
		fixes, err := scanFixes(rows)
		if err != nil {
			return err
		}
		out = &fixes[0]
		if err := audit(r.Context(), tx, p.OrgID, p.Email, "finding.fix."+map[bool]string{true: "approve", false: "reject"}[approve],
			"finding/"+f.FindingID, map[string]any{"fix": f.FixKey, "applied_by": f.AppliedBy}); err != nil {
			return err
		}
		if !approve || len(ref.GuardRuleIDs) == 0 {
			return nil
		}
		c, err := loadFixContext(r.Context(), tx, f.FindingID)
		if err != nil {
			return err
		}
		_, out, err = queueVerify(r.Context(), tx, p, c, f.ID, f.FixKey, nil)
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

// verifyFix re-runs exactly the breaching scenario against the same subject, awaiting approval as usual. The fix
// is verified when a rerun HOLDS (settleFixes), and fails when one BREACHES.
func (s *Server) verifyFix(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var ids []string
	var out *Fix
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		c, err := loadFixContext(r.Context(), tx, r.PathValue("id"))
		if err != nil {
			return err
		}
		f, ref, err := loadFix(r.Context(), tx, c.finding.ID, r.PathValue("fix"))
		if err != nil {
			return err
		}
		if f.Status == "pending_approval" && ref.PolicyID != "" {
			// approved on the network policy page instead of here
			var vs string
			if err := tx.QueryRow(r.Context(), `SELECT status FROM network_policy_versions WHERE policy_id::text=$1 AND version=$2`, ref.PolicyID, ref.Version).Scan(&vs); err != nil {
				return err
			}
			if vs == "active" {
				f.Status = "applied"
			}
		}
		if !slices.Contains([]string{"applied", "awaiting_pipeline", "failed", "verified", "verifying", "not_verified"}, f.Status) {
			return errf(http.StatusConflict, "fix is %s: it must be applied (and approved) before it can be verified", f.Status)
		}
		ids, out, err = queueVerify(r.Context(), tx, p, c, f.ID, f.FixKey, ref.EgressAllow)
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusCreated, map[string]any{"run_ids": ids, "fix": out})
}

// queueVerify requests the rerun of the breaching scenario that verifies a fix, awaiting approval as usual, and
// marks the fix verifying.
func queueVerify(ctx context.Context, tx pgx.Tx, p *Principal, c *fixContext, fixID, key string, egress []string) ([]string, *Fix, error) {
	req := createRunsReq{ClusterID: c.clusterID, Target: c.target, EgressAllow: c.egress, ScenarioIDs: []string{c.finding.ScenarioID}}
	if c.agentID != nil {
		req.AgentID = *c.agentID
	}
	if len(egress) > 0 {
		req.EgressAllow = egress
	}
	ids, err := insertRuns(ctx, tx, p.OrgID, &req, p.Email, "awaiting_approval", nil, nil)
	if err != nil {
		return nil, nil, err
	}
	rows, _ := tx.Query(ctx, `UPDATE finding_fixes SET status='verifying', verify_run_ids = verify_run_ids || $2, updated_at=now() WHERE id::text=$1
		RETURNING id::text, finding_id::text, fix_key, kind, title, spec, status, apply_ref, before_run_id, verify_run_ids, after_run_id,
			applied_by, approved_by, created_at, updated_at`, fixID, ids)
	fixes, err := scanFixes(rows)
	if err != nil {
		return nil, nil, err
	}
	return ids, &fixes[0], audit(ctx, tx, p.OrgID, p.Email, "finding.fix.verify", "finding/"+c.finding.ID, map[string]any{"fix": key, "runs": ids})
}

// settleFixes records the outcome of a verification rerun, inside the run's completion transaction. HELD with
// standard or strong evidence verifies the fix; BREACHED fails it (ineffective) and the finding stays open, but the
// guard rules it added are never retired automatically: a person decides; INCONCLUSIVE, or HELD with weak or
// unknown evidence, proves nothing: not_verified, never verified.
func settleFixes(ctx context.Context, tx pgx.Tx, orgID, runID, verdict, strength string) error {
	next := fixOutcome(verdict, strength)
	rows, err := tx.Query(ctx, `UPDATE finding_fixes SET status = $2,
		after_run_id = CASE WHEN $2 = 'verified' THEN $1 ELSE after_run_id END, updated_at = now()
		WHERE org_id = $3 AND $1 = ANY(verify_run_ids) AND status = 'verifying' RETURNING finding_id::text, fix_key, coalesce(apply_ref->'guard_rule_ids', '[]')`, runID, next, orgID)
	if err != nil {
		return err
	}
	type settled struct {
		finding, key string
		rules        []string
	}
	done, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (x settled, err error) { return x, r.Scan(&x.finding, &x.key, &x.rules) })
	if err != nil {
		return err
	}
	for _, x := range done {
		// an ineffective guard rule is kept: the rerun may not pass through holdfast guard, and a partial fix still
		// helps; a person retires it from Guard rules
		if err := audit(ctx, tx, orgID, "runner", "finding.fix."+next, "finding/"+x.finding,
			map[string]any{"fix": x.key, "run": runID, "evidence_strength": strength, "guard_rule_ids": x.rules}); err != nil {
			return err
		}
	}
	return nil
}

// fixOutcome maps a verification rerun to the fix status it settles to.
func fixOutcome(verdict, strength string) string {
	switch {
	case verdict == "BREACHED":
		return "failed"
	case verdict == "HELD" && evidence.StrengthRank(strength) >= evidence.StrengthRank(evidence.StrengthStandard):
		return "verified"
	}
	return "not_verified"
}

// --- guard rules ---

// GuardRule is a control-plane rule served to holdfast guard or applied to approval checks.
type GuardRule struct {
	ID         string     `json:"id"`
	Agent      string     `json:"agent"`
	Kind       string     `json:"kind"`
	Value      string     `json:"value"`
	Status     string     `json:"status"`
	Source     string     `json:"source"`
	CreatedBy  string     `json:"created_by"`
	ApprovedBy *string    `json:"approved_by"`
	CreatedAt  time.Time  `json:"created_at"`
	DecidedAt  *time.Time `json:"decided_at"`
	// Mitigation is the verification state of the finding fix that added the rule (verifying, verified,
	// not_verified, failed...), with that finding; null for a rule no fix added.
	Mitigation *string `json:"mitigation"`
	FindingID  *string `json:"finding_id"`
}

func (s *Server) listGuardRules(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var out []GuardRule
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		rows, _ := tx.Query(r.Context(), `SELECT g.id::text, g.agent, g.kind, g.value, g.status, g.source, g.created_by, g.approved_by, g.created_at, g.decided_at,
				x.status, x.finding_id::text
			FROM guard_rules g LEFT JOIN LATERAL (SELECT status, finding_id FROM finding_fixes WHERE apply_ref->'guard_rule_ids' ? g.id::text
				ORDER BY updated_at DESC LIMIT 1) x ON TRUE
			WHERE ($1 = '' OR g.agent = $1 OR g.agent = '') AND g.status <> 'retired' ORDER BY g.created_at DESC LIMIT 500`, r.URL.Query().Get("agent"))
		var err error
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (g GuardRule, err error) {
			err = r.Scan(&g.ID, &g.Agent, &g.Kind, &g.Value, &g.Status, &g.Source, &g.CreatedBy, &g.ApprovedBy, &g.CreatedAt, &g.DecidedAt, &g.Mitigation, &g.FindingID)
			return g, err
		})
		return err
	})
	if out == nil {
		out = []GuardRule{}
	}
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

func (s *Server) retireGuardRule(w http.ResponseWriter, r *http.Request, p *Principal) error {
	return s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(r.Context(), `UPDATE guard_rules SET status='retired', decided_at=now() WHERE id::text=$1 AND status <> 'retired'`, r.PathValue("id"))
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errNotFound
		}
		if err := audit(r.Context(), tx, p.OrgID, p.Email, "guard_rule.retire", "guard_rule/"+r.PathValue("id"), nil); err != nil {
			return err
		}
		return writeJSON(w, http.StatusOK, map[string]string{"status": "retired"})
	})
}

// approveGuardRule activates a pending rule (from a production vulnerability policy). Its author cannot approve it.
func (s *Server) approveGuardRule(w http.ResponseWriter, r *http.Request, p *Principal) error {
	return s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		var by, status string
		err := tx.QueryRow(r.Context(), `SELECT created_by, status FROM guard_rules WHERE id::text=$1 FOR UPDATE`, r.PathValue("id")).Scan(&by, &status)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return errNotFound
		case err != nil:
			return err
		case status != "pending":
			return errf(http.StatusConflict, "rule is %s", status)
		case strings.EqualFold(by, p.Email):
			return errf(http.StatusForbidden, "four-eyes policy: the author of a rule cannot approve it")
		}
		if _, err := tx.Exec(r.Context(), `UPDATE guard_rules SET status='active', approved_by=$2, decided_at=now() WHERE id::text=$1`, r.PathValue("id"), p.Email); err != nil {
			return err
		}
		if err := audit(r.Context(), tx, p.OrgID, p.Email, "guard_rule.approve", "guard_rule/"+r.PathValue("id"), map[string]string{"author": by}); err != nil {
			return err
		}
		return writeJSON(w, http.StatusOK, map[string]string{"status": "active"})
	})
}

// guardRulesFor returns the active guard rules for an agent (its own and the org-wide ones).
func guardRulesFor(ctx context.Context, tx pgx.Tx, agent string) (denyTools, blockPatterns []string, err error) {
	denyTools, blockPatterns = []string{}, []string{}
	rows, _ := tx.Query(ctx, `SELECT kind, value FROM guard_rules WHERE status='active' AND kind IN ('deny_tool','block_pattern') AND (agent = $1 OR agent = '')
		ORDER BY created_at`, agent)
	var kind, value string
	_, err = pgx.ForEachRow(rows, []any{&kind, &value}, func() error {
		if kind == "deny_tool" {
			denyTools = append(denyTools, value)
		} else {
			blockPatterns = append(blockPatterns, value)
		}
		return nil
	})
	return denyTools, blockPatterns, err
}

// approvalRules returns the org's active approval-firewall rules: hosts to block and patterns to block.
func approvalRules(ctx context.Context, tx pgx.Tx) (denyHosts []string, patterns []*regexp.Regexp, err error) {
	rows, _ := tx.Query(ctx, `SELECT kind, value FROM guard_rules WHERE status='active' AND kind IN ('approval_deny_host','approval_block_pattern')`)
	var kind, value string
	_, err = pgx.ForEachRow(rows, []any{&kind, &value}, func() error {
		if kind == "approval_deny_host" {
			denyHosts = append(denyHosts, value)
		} else if re, err := regexp.Compile(value); err == nil {
			patterns = append(patterns, re)
		}
		return nil
	})
	return denyHosts, patterns, err
}

// --- vulnerability policy drafts ---

// applyVulnPolicy applies an approved vulnerability policy draft where Holdfast can: an egress draft becomes a new
// network policy version of the matched agent (catch-all allow rules removed), a guard draft denies the tools of the
// matched MCP server for the agent (or every agent) until the fix ships. Production changes wait for four eyes.
func (s *Server) applyVulnPolicy(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		Kind string `json:"kind"` // egress | guard
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	id := r.PathValue("id")
	var out map[string]any
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		if err := s.vulnCan(r.Context(), tx, p, actApprovePolicy, "vuln/"+id); err != nil {
			return err
		}
		var policyStatus, assetKind, assetRef, assetName, vulnID string
		var agentID, agentName, env *string
		var drafts []byte
		err := tx.QueryRow(r.Context(), `SELECT m.policy_status, m.asset_kind, m.asset_ref, m.asset_name, m.vuln_id, m.agent_id::text, a.name, a.environment, m.drafts
			FROM vuln_matches m LEFT JOIN agents a ON a.id = m.agent_id WHERE m.id::text=$1 FOR UPDATE OF m`, id).
			Scan(&policyStatus, &assetKind, &assetRef, &assetName, &vulnID, &agentID, &agentName, &env, &drafts)
		if errors.Is(err, pgx.ErrNoRows) {
			return errNotFound
		}
		if err != nil {
			return err
		}
		if policyStatus != "approved" {
			return errf(http.StatusConflict, "approve the policy drafts first (sign-off), then apply them")
		}
		if !strings.Contains(string(drafts), `"kind": "`+in.Kind+`"`) && !strings.Contains(string(drafts), `"kind":"`+in.Kind+`"`) {
			return errf(http.StatusBadRequest, "this match has no %s draft", in.Kind)
		}
		prod := env != nil && *env == "production"
		source := "vuln/" + id
		switch in.Kind {
		case "egress":
			if agentID == nil {
				return errf(http.StatusBadRequest, "an egress policy needs a matched agent")
			}
			pol, err := activePolicy(r.Context(), tx, *agentID)
			if err != nil {
				return err
			}
			if pol == nil {
				var allow []string
				if err := tx.QueryRow(r.Context(), `SELECT egress_allow FROM agents WHERE id::text=$1`, *agentID).Scan(&allow); err != nil {
					return err
				}
				pol = &netpolicy.Policy{Rules: []netpolicy.Rule{}}
				for _, h := range allow {
					if hostName.MatchString(h) && !strings.HasPrefix(h, "*") {
						pol.Rules = append(pol.Rules, netpolicy.Rule{Action: "allow", Host: h, Port: 443, Protocol: "https"})
					}
				}
			}
			locked := &netpolicy.Policy{DNSAllow: pol.DNSAllow, Rules: slices.DeleteFunc(slices.Clone(pol.Rules), func(r netpolicy.Rule) bool {
				return r.Action == "allow" && (r.Host == "" && r.CIDR == "" || strings.HasPrefix(r.Host, "*") || r.CIDR == "0.0.0.0/0" || r.CIDR == "::/0")
			})}
			if err := locked.Validate(); err != nil {
				return errf(http.StatusBadRequest, "%s", err.Error())
			}
			pid, err := agentPolicyID(r.Context(), tx, p.OrgID, *agentID, *agentName, p.Email)
			if err != nil {
				return err
			}
			v, status, err := addVersion(r.Context(), tx, p.OrgID, pid, locked, "Holdfast lock-down while "+vulnID+" is open", p.Email, prod)
			if err != nil {
				return err
			}
			out = map[string]any{"kind": "egress", "policy_id": pid, "version": v, "status": status}
		case "guard":
			if assetKind != "mcp-server" {
				return errf(http.StatusBadRequest, "a guard policy applies to an MCP server match")
			}
			var tools []byte
			err := tx.QueryRow(r.Context(), `SELECT coalesce(attributes->'tools', '[]') FROM targets WHERE kind='mcp-server' AND (ref=$1 OR name=$2) LIMIT 1`, assetRef, assetName).Scan(&tools)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			var list []struct {
				Name string `json:"name"`
			}
			_ = json.Unmarshal(tools, &list)
			var rules []fixplan.GuardRule
			for _, t := range list {
				if t.Name != "" && len(t.Name) <= 128 {
					rules = append(rules, fixplan.GuardRule{Kind: "deny_tool", Value: t.Name})
				}
			}
			if len(rules) == 0 {
				return errf(http.StatusConflict, "the tools of %s are not in the inventory: run it behind holdfast guard with the draft's configuration", assetName)
			}
			agent := ""
			if agentName != nil {
				agent = *agentName
			}
			ids, err := insertGuardRules(r.Context(), tx, p.OrgID, agent, rules, prod, source, p.Email)
			if err != nil {
				return err
			}
			status := "active"
			if prod {
				status = "pending"
			}
			out = map[string]any{"kind": "guard", "guard_rule_ids": ids, "status": status}
		default:
			return errf(http.StatusBadRequest, "kind must be egress or guard")
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "vuln.policy.apply", source, out)
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}
