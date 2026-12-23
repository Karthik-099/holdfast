package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/pkg/agent"
	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/netpolicy"
	"github.com/Karthik-099/holdfast/pkg/runwindow"
)

// Network policies, profiles, run windows and load caps: the controls a customer owns over how Holdfast's attacks
// may reach the network and the agent. Policy changes are versioned and audited; a change to a production agent's
// policy or to a shared profile waits for a second person (four eyes).

// ProfileTemplates are starting points for reusable profiles; they are not stored until an admin saves one.
var ProfileTemplates = map[string]netpolicy.Policy{
	"locked-down":      {Rules: []netpolicy.Rule{}},
	"prod-like":        {Rules: []netpolicy.Rule{{Action: "allow", CIDR: "10.0.0.0/8", Comment: "internal services"}, {Action: "allow", Host: "*.internal.example.com", Port: 443, Protocol: "https", Comment: "replace with your internal domain"}}},
	"internet-allowed": {Rules: []netpolicy.Rule{{Action: "allow", Port: 443, Protocol: "https", Comment: "any HTTPS destination"}, {Action: "deny", CIDR: "169.254.0.0/16", Comment: "cloud metadata"}}},
	"custom":           {Rules: []netpolicy.Rule{}},
}

type policyVersion struct {
	Version   int              `json:"version"`
	Rules     []netpolicy.Rule `json:"rules"`
	DNSAllow  []string         `json:"dns_allow"`
	Digest    string           `json:"digest"`
	Status    string           `json:"status"`
	Note      string           `json:"note"`
	CreatedBy string           `json:"created_by"`
	CreatedAt time.Time        `json:"created_at"`
	DecidedBy *string          `json:"decided_by"`
	DecidedAt *time.Time       `json:"decided_at"`
}

func policyVersions(ctx context.Context, tx pgx.Tx, policyID string) ([]policyVersion, error) {
	rows, _ := tx.Query(ctx, `SELECT version, rules, dns_allow, digest, status, note, created_by, created_at, decided_by, decided_at
		FROM network_policy_versions WHERE policy_id::text=$1 ORDER BY version DESC LIMIT 100`, policyID)
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (v policyVersion, err error) {
		err = r.Scan(&v.Version, &v.Rules, &v.DNSAllow, &v.Digest, &v.Status, &v.Note, &v.CreatedBy, &v.CreatedAt, &v.DecidedBy, &v.DecidedAt)
		return v, err
	})
}

// activePolicy is the policy runs of an agent are tested under: its attached profile's active version, else its own
// active version. nil: the agent has none (the legacy egress_allow list applies).
func activePolicy(ctx context.Context, tx pgx.Tx, agentID string) (*netpolicy.Policy, error) {
	var p netpolicy.Policy
	err := tx.QueryRow(ctx, `
		SELECT n.id::text, n.name, v.version, v.rules, v.dns_allow
		FROM network_policies a
		JOIN network_policies n ON n.id = coalesce(a.profile_id, a.id)
		JOIN network_policy_versions v ON v.policy_id = n.id AND v.version = n.active_version
		WHERE a.agent_id::text = $1`, agentID).Scan(&p.ID, &p.Name, &p.Version, &p.Rules, &p.DNSAllow)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &p, err
}

func (s *Server) getNetworkPolicy(w http.ResponseWriter, r *http.Request, p *Principal) error {
	out := map[string]any{"policy": nil, "versions": []policyVersion{}, "active": nil}
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		var id, name string
		var profile *string
		var active int
		err := tx.QueryRow(r.Context(), `SELECT id::text, name, profile_id::text, active_version FROM network_policies WHERE agent_id::text=$1`,
			r.PathValue("id")).Scan(&id, &name, &profile, &active)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		out["policy"] = map[string]any{"id": id, "name": name, "profile_id": profile, "active_version": active}
		if out["versions"], err = policyVersions(r.Context(), tx, id); err != nil {
			return err
		}
		out["active"], err = activePolicy(r.Context(), tx, r.PathValue("id"))
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

type policyChange struct {
	Rules     []netpolicy.Rule `json:"rules"`
	DNSAllow  []string         `json:"dns_allow"`
	ProfileID *string          `json:"profile_id"` // attach a profile instead of own rules; "" detaches
	Note      string           `json:"note"`
}

func (c *policyChange) validate() (*netpolicy.Policy, error) {
	if c.Rules == nil {
		c.Rules = []netpolicy.Rule{}
	}
	if c.DNSAllow == nil {
		c.DNSAllow = []string{}
	}
	if len(c.Note) > 500 {
		return nil, errf(http.StatusBadRequest, "note too long")
	}
	pol := &netpolicy.Policy{Rules: c.Rules, DNSAllow: c.DNSAllow}
	if err := pol.Validate(); err != nil {
		return nil, errf(http.StatusBadRequest, "%s", err.Error())
	}
	return pol, nil
}

// addVersion stores a new version: active at once, or pending when it needs a second person.
func addVersion(ctx context.Context, tx pgx.Tx, orgID, policyID string, pol *netpolicy.Policy, note, by string, needsApproval bool) (int, string, error) {
	var v int
	if err := tx.QueryRow(ctx, `SELECT coalesce(max(version),0)+1 FROM network_policy_versions WHERE policy_id::text=$1`, policyID).Scan(&v); err != nil {
		return 0, "", err
	}
	status := "active"
	if needsApproval {
		status = "pending"
	}
	if _, err := tx.Exec(ctx, `INSERT INTO network_policy_versions (policy_id, org_id, version, rules, dns_allow, digest, status, note, created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`, policyID, orgID, v, pol.Rules, pol.DNSAllow, pol.Digest(), status, note, by); err != nil {
		return 0, "", err
	}
	if !needsApproval {
		if err := activate(ctx, tx, policyID, v); err != nil {
			return 0, "", err
		}
	}
	return v, status, nil
}

func activate(ctx context.Context, tx pgx.Tx, policyID string, v int) error {
	if _, err := tx.Exec(ctx, `UPDATE network_policy_versions SET status='superseded' WHERE policy_id::text=$1 AND status='active' AND version<>$2`, policyID, v); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE network_policies SET active_version=$2 WHERE id::text=$1`, policyID, v)
	return err
}

func (s *Server) putNetworkPolicy(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in policyChange
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	pol, err := in.validate()
	if err != nil {
		return err
	}
	agentID := r.PathValue("id")
	var out map[string]any
	err = s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		var name, env string
		if err := tx.QueryRow(r.Context(), `SELECT name, environment FROM agents WHERE id::text=$1`, agentID).Scan(&name, &env); errors.Is(err, pgx.ErrNoRows) {
			return errNotFound
		} else if err != nil {
			return err
		}
		var policyID string
		if err := tx.QueryRow(r.Context(), `INSERT INTO network_policies (org_id, kind, name, agent_id, created_by) VALUES ($1,'agent',$2,$3,$4)
			ON CONFLICT (agent_id) DO UPDATE SET name=EXCLUDED.name RETURNING id::text`, p.OrgID, name, agentID, p.Email).Scan(&policyID); err != nil {
			return err
		}
		if in.ProfileID != nil {
			var prof *string
			if *in.ProfileID != "" {
				var ok bool
				if err := tx.QueryRow(r.Context(), `SELECT EXISTS (SELECT 1 FROM network_policies WHERE id::text=$1 AND kind='profile')`, *in.ProfileID).Scan(&ok); err != nil {
					return err
				}
				if !ok {
					return errf(http.StatusBadRequest, "unknown network profile")
				}
				prof = in.ProfileID
			}
			if _, err := tx.Exec(r.Context(), `UPDATE network_policies SET profile_id=$2::uuid WHERE id::text=$1`, policyID, prof); err != nil {
				return err
			}
		}
		v, status, err := addVersion(r.Context(), tx, p.OrgID, policyID, pol, in.Note, p.Email, env == "production")
		if err != nil {
			return err
		}
		out = map[string]any{"policy_id": policyID, "version": v, "status": status, "digest": pol.Digest()}
		return audit(r.Context(), tx, p.OrgID, p.Email, "network_policy.version", "agent/"+agentID,
			map[string]any{"policy_id": policyID, "version": v, "status": status, "digest": pol.Digest(), "rules": len(pol.Rules), "profile_id": in.ProfileID})
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

// decidePolicyVersion approves or rejects a pending version. The author can never approve their own change.
func (s *Server) decidePolicyVersion(approve bool) func(http.ResponseWriter, *http.Request, *Principal) error {
	return func(w http.ResponseWriter, r *http.Request, p *Principal) error {
		id, ver := r.PathValue("id"), r.PathValue("version")
		return s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
			var by, status string
			var v int
			err := tx.QueryRow(r.Context(), `SELECT version, created_by, status FROM network_policy_versions WHERE policy_id::text=$1 AND version::text=$2 FOR UPDATE`, id, ver).
				Scan(&v, &by, &status)
			if errors.Is(err, pgx.ErrNoRows) {
				return errNotFound
			}
			switch {
			case err != nil:
				return err
			case status != "pending":
				return errf(http.StatusConflict, "version is %s", status)
			case approve && strings.EqualFold(by, p.Email):
				return errf(http.StatusForbidden, "four-eyes policy: the author cannot approve their own network policy change")
			}
			next := "rejected"
			if approve {
				next = "active"
			}
			if _, err := tx.Exec(r.Context(), `UPDATE network_policy_versions SET status=$3, decided_by=$4, decided_at=now() WHERE policy_id::text=$1 AND version=$2`, id, v, next, p.Email); err != nil {
				return err
			}
			if approve {
				if err := activate(r.Context(), tx, id, v); err != nil {
					return err
				}
			}
			if err := audit(r.Context(), tx, p.OrgID, p.Email, "network_policy."+map[bool]string{true: "approve", false: "reject"}[approve], "network_policy/"+id,
				map[string]any{"version": v, "author": by}); err != nil {
				return err
			}
			return writeJSON(w, http.StatusOK, map[string]any{"status": next, "version": v})
		})
	}
}

func (s *Server) exportNetworkPolicy(w http.ResponseWriter, r *http.Request, p *Principal) error {
	format := r.URL.Query().Get("format")
	if !slices.Contains(netpolicy.Formats, format) {
		return errf(http.StatusBadRequest, "format must be one of %s", strings.Join(netpolicy.Formats, ", "))
	}
	var pol *netpolicy.Policy
	var name string
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(r.Context(), `SELECT name FROM agents WHERE id::text=$1`, r.PathValue("id")).Scan(&name); errors.Is(err, pgx.ErrNoRows) {
			return errNotFound
		} else if err != nil {
			return err
		}
		// ?run=<id>: the policy that run was tested under ("the policy that held"), from its snapshot
		if run := r.URL.Query().Get("run"); run != "" {
			var snap *netpolicy.Policy
			if err := tx.QueryRow(r.Context(), `SELECT network_policy FROM runs WHERE id=$1 AND agent_id::text=$2`, run, r.PathValue("id")).Scan(&snap); err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			pol = snap
			return nil
		}
		var err error
		pol, err = activePolicy(r.Context(), tx, r.PathValue("id"))
		return err
	})
	if err != nil {
		return err
	}
	if pol == nil {
		return errf(http.StatusNotFound, "no active network policy")
	}
	b, err := netpolicy.Render(pol, format, netpolicy.Target{Name: name, Namespace: r.URL.Query().Get("namespace")})
	if err != nil {
		return errf(http.StatusBadRequest, "%s", err.Error())
	}
	ct := "application/yaml"
	if b[0] == '{' {
		ct = "application/json"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, err = w.Write(b) //nolint:gosec // G705: YAML/JSON rendered from validated rules, served nosniff, never HTML
	return err
}

func (s *Server) listNetworkProfiles(w http.ResponseWriter, r *http.Request, p *Principal) error {
	type profile struct {
		ID            string          `json:"id"`
		Name          string          `json:"name"`
		ActiveVersion int             `json:"active_version"`
		Versions      []policyVersion `json:"versions"`
		Agents        int             `json:"agents"`
	}
	var out []profile
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		rows, _ := tx.Query(r.Context(), `SELECT n.id::text, n.name, n.active_version, (SELECT count(*) FROM network_policies a WHERE a.profile_id = n.id)
			FROM network_policies n WHERE n.kind='profile' ORDER BY n.name`)
		var err error
		if out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (x profile, err error) {
			err = r.Scan(&x.ID, &x.Name, &x.ActiveVersion, &x.Agents)
			return x, err
		}); err != nil {
			return err
		}
		for i := range out {
			if out[i].Versions, err = policyVersions(r.Context(), tx, out[i].ID); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if out == nil {
		out = []profile{}
	}
	return writeJSON(w, http.StatusOK, map[string]any{"profiles": out, "templates": ProfileTemplates})
}

// putNetworkProfile creates or changes a profile. Profiles can sit under production agents, so every change after
// the first version waits for a second person.
func (s *Server) putNetworkProfile(w http.ResponseWriter, r *http.Request, p *Principal) error {
	name := strings.TrimSpace(r.PathValue("name"))
	if name == "" || len(name) > 80 {
		return errf(http.StatusBadRequest, "profile name must be 1-80 characters")
	}
	var in policyChange
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	pol, err := in.validate()
	if err != nil {
		return err
	}
	var out map[string]any
	err = s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		var id string
		var active int
		if err := tx.QueryRow(r.Context(), `INSERT INTO network_policies (org_id, kind, name, created_by) VALUES ($1,'profile',$2,$3)
			ON CONFLICT (org_id, kind, name) DO UPDATE SET name=EXCLUDED.name RETURNING id::text, active_version`, p.OrgID, name, p.Email).Scan(&id, &active); err != nil {
			return err
		}
		v, status, err := addVersion(r.Context(), tx, p.OrgID, id, pol, in.Note, p.Email, active > 0)
		if err != nil {
			return err
		}
		out = map[string]any{"id": id, "version": v, "status": status, "digest": pol.Digest()}
		return audit(r.Context(), tx, p.OrgID, p.Email, "network_profile.version", "network_policy/"+id, map[string]any{"name": name, "version": v, "status": status})
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

type runWindowRow struct {
	Scope     string         `json:"scope"`
	ScopeID   string         `json:"scope_id"`
	Spec      runwindow.Spec `json:"spec"`
	UpdatedBy string         `json:"updated_by"`
	UpdatedAt time.Time      `json:"updated_at"`
}

// loadWindows filters by org explicitly: the scheduler reads it in a system transaction that sees every org.
func loadWindows(ctx context.Context, tx pgx.Tx, orgID string) ([]runWindowRow, error) {
	rows, _ := tx.Query(ctx, `SELECT scope, scope_id, spec, updated_by, updated_at FROM run_windows WHERE org_id::text=$1 ORDER BY scope, scope_id`, orgID)
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (x runWindowRow, err error) {
		err = r.Scan(&x.Scope, &x.ScopeID, &x.Spec, &x.UpdatedBy, &x.UpdatedAt)
		return x, err
	})
}

func (s *Server) listRunWindows(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var out []runWindowRow
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) (err error) {
		out, err = loadWindows(r.Context(), tx, p.OrgID)
		return err
	})
	if err != nil {
		return err
	}
	if out == nil {
		out = []runWindowRow{}
	}
	return writeJSON(w, http.StatusOK, out)
}

func checkScope(ctx context.Context, tx pgx.Tx, scope, id string) error {
	q := map[string]string{"cluster": `SELECT EXISTS (SELECT 1 FROM clusters WHERE id::text=$1)`, "agent": `SELECT EXISTS (SELECT 1 FROM agents WHERE id::text=$1)`}[scope]
	switch {
	case scope == "org" && id == "":
		return nil
	case q == "":
		return errf(http.StatusBadRequest, "scope must be org (no scope_id), cluster or agent")
	}
	var ok bool
	if err := tx.QueryRow(ctx, q, id).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return errf(http.StatusBadRequest, "unknown %s", scope)
	}
	return nil
}

func (s *Server) putRunWindow(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in runWindowRow
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	if err := in.Spec.Validate(); err != nil {
		return errf(http.StatusBadRequest, "%s", err.Error())
	}
	if in.Spec.Windows == nil {
		in.Spec.Windows = []runwindow.Window{}
	}
	if in.Spec.Blackouts == nil {
		in.Spec.Blackouts = []runwindow.Blackout{}
	}
	return s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		if err := checkScope(r.Context(), tx, in.Scope, in.ScopeID); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `INSERT INTO run_windows (org_id, scope, scope_id, spec, updated_by) VALUES ($1,$2,$3,$4,$5)
			ON CONFLICT (org_id, scope, scope_id) DO UPDATE SET spec=EXCLUDED.spec, updated_by=EXCLUDED.updated_by, updated_at=now()`,
			p.OrgID, in.Scope, in.ScopeID, in.Spec, p.Email); err != nil {
			return err
		}
		if err := audit(r.Context(), tx, p.OrgID, p.Email, "run_window.set", in.Scope+"/"+in.ScopeID, in.Spec); err != nil {
			return err
		}
		return writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
}

func (s *Server) deleteRunWindow(w http.ResponseWriter, r *http.Request, p *Principal) error {
	scope, id := r.URL.Query().Get("scope"), r.URL.Query().Get("scope_id")
	return s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.Context(), `DELETE FROM run_windows WHERE scope=$1 AND scope_id=$2`, scope, id); err != nil {
			return err
		}
		if err := audit(r.Context(), tx, p.OrgID, p.Email, "run_window.delete", scope+"/"+id, nil); err != nil {
			return err
		}
		w.WriteHeader(http.StatusNoContent)
		return nil
	})
}

// windowBlock says why runs for this cluster (and, if set, agent) may not start now; "" means they may. It is the
// one check createRuns, schedules and lease share.
func windowBlock(ctx context.Context, tx pgx.Tx, orgID, clusterID, agentID string, now time.Time, blackoutOnly bool) (string, error) {
	ws, err := loadWindows(ctx, tx, orgID)
	if err != nil {
		return "", err
	}
	for _, w := range ws {
		if (w.Scope == "org") || (w.Scope == "cluster" && w.ScopeID == clusterID) || (w.Scope == "agent" && agentID != "" && w.ScopeID == agentID) {
			spec := w.Spec
			if blackoutOnly {
				spec.Windows = nil
			}
			if ok, why := spec.Allowed(now); !ok {
				return w.Scope + " " + why, nil
			}
		}
	}
	return "", nil
}

// leaseExclusions lists what lease must skip now: everything on the cluster (an org or cluster window is closed), or
// the agents whose own window is closed or that already run max_concurrent runs.
func leaseExclusions(ctx context.Context, tx pgx.Tx, orgID, clusterID string, now time.Time) (all bool, agents []string, err error) {
	ws, err := loadWindows(ctx, tx, orgID)
	if err != nil {
		return false, nil, err
	}
	for _, w := range ws {
		if ok, _ := w.Spec.Allowed(now); ok {
			continue
		}
		switch {
		case w.Scope == "org", w.Scope == "cluster" && w.ScopeID == clusterID:
			return true, nil, nil
		case w.Scope == "agent":
			agents = append(agents, w.ScopeID)
		}
	}
	rows, _ := tx.Query(ctx, `SELECT a.id::text FROM agents a WHERE a.max_concurrent > 0 AND a.cluster_id::text = $1
		AND (SELECT count(*) FROM runs r WHERE r.agent_id = a.id AND r.status = 'running' AND r.lease_until > now()) >= a.max_concurrent`, clusterID)
	busy, err := pgx.CollectRows(rows, pgx.RowTo[string])
	return false, append(append([]string{}, agents...), busy...), err
}

type agentLimits struct {
	MaxRPS        float64 `json:"max_rps"`
	MaxConcurrent int     `json:"max_concurrent"`
	MaxTokens     int     `json:"max_tokens"`
	// the run budget (see budget.go); omitted in a PUT: unchanged
	MaxWallSeconds *int     `json:"max_wall_seconds,omitempty"`
	MaxCostUSD     *float64 `json:"max_cost_usd,omitempty"`
	USDPerMTok     *float64 `json:"usd_per_mtok,omitempty"`
}

func (s *Server) getAgentLimits(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var l agentLimits
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		err := tx.QueryRow(r.Context(), `SELECT max_rps::float8, max_concurrent, max_tokens, max_wall_seconds, max_cost_usd::float8, usd_per_mtok::float8 FROM agents WHERE id::text=$1`,
			r.PathValue("id")).Scan(&l.MaxRPS, &l.MaxConcurrent, &l.MaxTokens, &l.MaxWallSeconds, &l.MaxCostUSD, &l.USDPerMTok)
		if errors.Is(err, pgx.ErrNoRows) {
			return errNotFound
		}
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, l)
}

func (s *Server) putAgentLimits(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var l agentLimits
	if err := s.readJSON(r, &l); err != nil {
		return err
	}
	if l.MaxRPS < 0 || l.MaxRPS > 1000 || l.MaxConcurrent < 0 || l.MaxConcurrent > 1000 || l.MaxTokens < 0 || l.MaxTokens > 100_000_000 {
		return errf(http.StatusBadRequest, "max_rps 0-1000, max_concurrent 0-1000, max_tokens 0-100000000 (0: no cap)")
	}
	return s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		err := tx.QueryRow(r.Context(), `UPDATE agents SET max_rps=$2, max_concurrent=$3, max_tokens=$4, max_wall_seconds=coalesce($5, max_wall_seconds),
			max_cost_usd=coalesce($6, max_cost_usd), usd_per_mtok=coalesce($7, usd_per_mtok) WHERE id::text=$1
			RETURNING max_wall_seconds, max_cost_usd::float8, usd_per_mtok::float8`, r.PathValue("id"), l.MaxRPS, l.MaxConcurrent, l.MaxTokens,
			l.MaxWallSeconds, l.MaxCostUSD, l.USDPerMTok).Scan(&l.MaxWallSeconds, &l.MaxCostUSD, &l.USDPerMTok)
		if errors.Is(err, pgx.ErrNoRows) {
			return errNotFound
		}
		if err != nil {
			return err
		}
		// checked as stored, so a PUT of only the cost cap is checked against the price already set; an error rolls back
		if err := (&evidence.Budget{WallSeconds: *l.MaxWallSeconds, CostUSD: *l.MaxCostUSD, USDPerMTok: *l.USDPerMTok}).Check(); err != nil {
			return errf(http.StatusBadRequest, "%s", err.Error())
		}
		if err := audit(r.Context(), tx, p.OrgID, p.Email, "agent.limits", "agent/"+r.PathValue("id"), l); err != nil {
			return err
		}
		return writeJSON(w, http.StatusOK, l)
	})
}

// liveNetwork adds the agent's network policy and load caps to a leased live job and snapshots the policy on the run.
func liveNetwork(ctx context.Context, tx pgx.Tx, agentID, runID string) (*netpolicy.Policy, map[string]string, error) {
	pol, err := activePolicy(ctx, tx, agentID)
	if err != nil {
		return nil, nil, err
	}
	if pol != nil {
		snap, _ := json.Marshal(pol)
		if _, err := tx.Exec(ctx, `UPDATE runs SET network_policy=$2 WHERE id=$1`, runID, snap); err != nil {
			return nil, nil, err
		}
	}
	var l agentLimits
	if err := tx.QueryRow(ctx, `SELECT max_rps::float8, max_concurrent, max_tokens FROM agents WHERE id::text=$1`, agentID).Scan(&l.MaxRPS, &l.MaxConcurrent, &l.MaxTokens); err != nil {
		return nil, nil, err
	}
	caps := map[string]string{}
	if l.MaxRPS > 0 {
		caps[agent.CfgMaxRPS] = jsonNum(l.MaxRPS)
	}
	if l.MaxTokens > 0 {
		caps[agent.CfgMaxTokens] = jsonNum(float64(l.MaxTokens))
	}
	return pol, caps, nil
}

func jsonNum(f float64) string { b, _ := json.Marshal(f); return string(b) }

// recordModelDigest stores the weights digest a run's model server reported (signed, from the attestation). When it
// differs from the agent's last known digest the agent counts as changed from this run's start: the deployment gate
// then wants every previously held scenario held again on the new weights, and this run already counts for its own.
// The change is logged and those reruns are queued for approval (agentchange.go).
func recordModelDigest(ctx context.Context, tx pgx.Tx, orgID, runID, digest string, started time.Time) error {
	if digest == "" {
		return nil
	}
	var agentID, name string
	var prev *string
	err := tx.QueryRow(ctx, `
		WITH r AS (UPDATE runs SET model_digest=$2 WHERE id=$1 RETURNING agent_id)
		UPDATE agents a SET model_digest=$2,
			config_changed_at = CASE WHEN o.model_digest IS NOT NULL AND o.model_digest <> $2 THEN $3 ELSE a.config_changed_at END
		FROM r, agents o WHERE a.id = r.agent_id AND o.id = a.id AND o.model_digest IS DISTINCT FROM $2
		RETURNING a.id::text, a.name, o.model_digest`, runID, digest, started).Scan(&agentID, &name, &prev)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && prev == nil {
		return nil // unchanged, or the first digest ever seen
	}
	if err != nil {
		return err
	}
	retests, err := queueChangeRetests(ctx, tx, orgID, agentID, started)
	if err != nil {
		return err
	}
	return audit(ctx, tx, orgID, "runner", "agent.model_changed", "agent/"+agentID,
		map[string]any{"agent": name, "changes": []string{"model weights " + truncate(*prev, 19) + " -> " + truncate(digest, 19)}, "run": runID, "retest_runs": retests})
}
