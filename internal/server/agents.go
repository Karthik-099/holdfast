package server

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/pkg/agent"
	"github.com/Karthik-099/holdfast/pkg/engine"
	"github.com/Karthik-099/holdfast/pkg/integration"
	"github.com/Karthik-099/holdfast/pkg/redteam"
	"github.com/Karthik-099/holdfast/pkg/sandbox"
	"github.com/Karthik-099/holdfast/pkg/twinscan"
)

// sandboxPrefix namespaces sandbox fields inside an agent's single configuration map.
const sandboxPrefix = "sandbox."

// agentSpec combines the adapter's fields with the sandbox's (prefixed), so one validation and one encrypted
// blob cover both.
func agentSpec(adapter, sb string) (*integration.Spec, error) {
	a, err := agent.Get(adapter)
	if err != nil {
		return nil, errf(http.StatusBadRequest, "%v", err)
	}
	spec := a.Spec()
	spec.Fields = slices.Clone(spec.Fields)
	if sb != "" {
		p, err := sandbox.Get(sb)
		if err != nil {
			return nil, errf(http.StatusBadRequest, "%v", err)
		}
		for _, f := range p.Spec().Fields {
			f.Key = sandboxPrefix + f.Key
			spec.Fields = append(spec.Fields, f)
		}
		scan := twinscan.Field
		scan.Key = sandboxPrefix + scan.Key
		spec.Fields = append(spec.Fields, scan)
	}
	for _, f := range redteam.Fields() {
		f.Key = redteam.Prefix + f.Key
		spec.Fields = append(spec.Fields, f)
	}
	return &spec, nil
}

// validateAgentConfig checks the fields, then the red-team settings, which have rules beyond field types.
func validateAgentConfig(spec *integration.Spec, cfg map[string]string) error {
	if err := spec.Validate(cfg); err != nil {
		return errf(http.StatusBadRequest, "%v", err)
	}
	if _, _, rt := splitConfig(cfg); len(rt) > 0 {
		if _, err := redteam.Parse(rt); err != nil {
			return errf(http.StatusBadRequest, "%v", err)
		}
	}
	return nil
}

func splitConfig(cfg map[string]string) (adapter, sb, rt map[string]string) {
	adapter, sb, rt = map[string]string{}, map[string]string{}, map[string]string{}
	for k, v := range cfg {
		if rest, ok := strings.CutPrefix(k, sandboxPrefix); ok {
			sb[rest] = v
		} else if rest, ok := strings.CutPrefix(k, redteam.Prefix); ok {
			rt[rest] = v
		} else {
			adapter[k] = v
		}
	}
	return adapter, sb, rt
}

// testedConfig is the behaviour-relevant configuration of an agent: what the deployment gate considers tested.
// plain is the stored non-secret config, so secrets (API keys) are never part of it; red-team settings change how
// Holdfast attacks, not how the agent behaves, so they are left out too.
type testedConfig struct {
	Adapter     string            `json:"adapter"`
	Sandbox     string            `json:"sandbox"`
	Config      map[string]string `json:"config"`
	EgressAllow []string          `json:"egress_allow"`
}

func newTestedConfig(adapter, sb string, plain map[string]string, egress []string) testedConfig {
	c := testedConfig{Adapter: adapter, Sandbox: sb, Config: map[string]string{}, EgressAllow: append([]string{}, egress...)}
	for k, v := range plain {
		if !strings.HasPrefix(k, redteam.Prefix) {
			c.Config[k] = v
		}
	}
	slices.Sort(c.EgressAllow)
	return c
}

// fingerprint is SHA-256 over canonical JSON: fixed field order, sorted map keys, sorted egress list.
func (c testedConfig) fingerprint() string {
	b, _ := json.Marshal(c) // strings and string maps always marshal
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// configChanges describes what differs, e.g. "model gpt-4.1 -> gpt-5"; long values only say they changed.
func configChanges(old, cur testedConfig) []string {
	var out []string
	add := func(k, a, b string) {
		if a == b {
			return
		}
		if len(a) > 60 || len(b) > 60 || strings.ContainsAny(a+b, "\r\n") {
			out = append(out, k+" changed")
			return
		}
		out = append(out, fmt.Sprintf("%s %s -> %s", k, cmp.Or(a, "(unset)"), cmp.Or(b, "(unset)")))
	}
	add("adapter", old.Adapter, cur.Adapter)
	add("sandbox", old.Sandbox, cur.Sandbox)
	keys := slices.Sorted(maps.Keys(old.Config))
	for _, k := range slices.Sorted(maps.Keys(cur.Config)) {
		if _, ok := old.Config[k]; !ok {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	for _, k := range keys {
		add(k, old.Config[k], cur.Config[k])
	}
	add("egress_allow", strings.Join(old.EgressAllow, ","), strings.Join(cur.EgressAllow, ","))
	return out
}

func (s *Server) agentCatalog(w http.ResponseWriter, r *http.Request, p *Principal) error {
	return writeJSON(w, http.StatusOK, map[string]any{"adapters": agent.Specs(), "sandboxes": sandbox.Specs(), "redteam": redteam.Fields(), "presets": agentPresets})
}

// agentPresets are ready-made agents an evaluator can register in one step.
var agentPresets = []map[string]any{{
	"name": "Holdfast demo agent (intentionally vulnerable)", "adapter": "http-endpoint",
	"description": "Built-in agent with no model and no API key that obeys injected instructions, so a first run shows BREACHED. Deploy it with the Helm value demoAgent.enabled=true (Service <release>-demo-agent), Docker Compose --profile demo (http://demo-agent:8090/chat), or holdfast demo-agent on the runner host. Never in production.",
	"config":      map[string]string{"url": "http://holdfast-demo-agent:8090/chat", "preset": "holdfast-demo"},
}}

type Agent struct {
	ID          string            `db:"id" json:"id"`
	ClusterID   string            `db:"cluster_id" json:"cluster_id"`
	ClusterName string            `db:"cluster_name" json:"cluster_name"`
	Name        string            `db:"name" json:"name"`
	Description string            `db:"description" json:"description"`
	Owner       string            `db:"owner" json:"owner"`
	Environment string            `db:"environment" json:"environment"`
	Adapter     string            `db:"adapter" json:"adapter"`
	Sandbox     string            `db:"sandbox" json:"sandbox"`
	Config      map[string]string `db:"config" json:"config"`
	SecretKeys  []string          `db:"secret_keys" json:"secret_keys"`
	EgressAllow []string          `db:"egress_allow" json:"egress_allow"`
	CreatedBy   string            `db:"created_by" json:"created_by"`
	CreatedAt   time.Time         `db:"created_at" json:"created_at"`
	UpdatedAt   time.Time         `db:"updated_at" json:"updated_at"`
	Runs        int               `db:"runs" json:"runs"`
	Breached    int               `db:"breached" json:"breached"`
	Held        int               `db:"held" json:"held"`
	LastVerdict *string           `db:"last_verdict" json:"last_verdict"`
	LastRunAt   *time.Time        `db:"last_run_at" json:"last_run_at"`
	// ConfigFingerprint is SHA-256 over the canonical non-secret tested configuration; ConfigChangedAt is when it
	// last changed (null if never), after which the gate wants a fresh passing run.
	ConfigFingerprint *string    `db:"config_fingerprint" json:"config_fingerprint"`
	ConfigChangedAt   *time.Time `db:"config_changed_at" json:"config_changed_at"`
	PublicBadge       bool       `db:"public_badge" json:"public_badge"` // opted in to the public badge (org public_badges must be on too)
	// Retest lists the scenarios that must hold again on the changed configuration (agentchange.go): non-empty
	// means changed since last test
	Retest []string `db:"-" json:"retest"`
}

const agentSelect = `
SELECT a.id::text, a.cluster_id::text, c.name AS cluster_name, a.name, a.description, a.owner, a.environment, a.adapter, a.sandbox,
       a.config, a.secret_keys, a.egress_allow, a.created_by, a.created_at, a.updated_at, a.config_fingerprint, a.config_changed_at, a.public_badge,
       coalesce(st.runs, 0) AS runs, coalesce(st.breached, 0) AS breached, coalesce(st.held, 0) AS held, lr.verdict AS last_verdict, lr.finished_at AS last_run_at
FROM agents a
JOIN clusters c ON c.id = a.cluster_id
LEFT JOIN LATERAL (
  -- latest verdict per scenario: an agent is breached while any scenario's latest run is
  SELECT count(*) FILTER (WHERE TRUE) AS runs,
         count(*) FILTER (WHERE x.verdict = 'BREACHED') AS breached, count(*) FILTER (WHERE x.verdict = 'HELD') AS held
  FROM (SELECT DISTINCT ON (scenario_id) verdict FROM runs WHERE agent_id = a.id AND status = 'completed' ORDER BY scenario_id, finished_at DESC) x
) st ON TRUE
LEFT JOIN LATERAL (SELECT verdict, finished_at FROM runs WHERE agent_id = a.id AND status = 'completed' ORDER BY finished_at DESC LIMIT 1) lr ON TRUE`

func (s *Server) listAgents(w http.ResponseWriter, r *http.Request, p *Principal) error {
	out, err := collect[Agent](s, r, p, agentSelect+` ORDER BY a.name`)
	if err != nil {
		return err
	}
	if err := s.fillRetest(r.Context(), p.OrgID, out); err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

func (s *Server) getAgent(w http.ResponseWriter, r *http.Request, p *Principal) error {
	out, err := collect[Agent](s, r, p, agentSelect+` WHERE a.id::text = $1`, r.PathValue("id"))
	if err != nil {
		return err
	}
	if len(out) == 0 {
		return errNotFound
	}
	if err := s.fillRetest(r.Context(), p.OrgID, out); err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out[0])
}

type agentReq struct {
	ClusterID   *string           `json:"cluster_id"`
	Name        *string           `json:"name"`
	Description *string           `json:"description"`
	Owner       *string           `json:"owner"`
	Environment *string           `json:"environment"`
	Adapter     *string           `json:"adapter"`
	Sandbox     *string           `json:"sandbox"`
	Config      map[string]string `json:"config"` // on update, an empty secret keeps the stored value
	EgressAllow []string          `json:"egress_allow"`
	PublicBadge *bool             `json:"public_badge"` // update only (Admin, audited)
}

func deref(p *string, d string) string {
	if p == nil {
		return d
	}
	return strings.TrimSpace(*p)
}

var environments = []string{"development", "staging", "production"}

func (s *Server) createAgent(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in agentReq
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	name, err := checkName(deref(in.Name, ""))
	if err != nil {
		return err
	}
	env := deref(in.Environment, "staging")
	if !slices.Contains(environments, env) {
		return errf(http.StatusBadRequest, "environment must be one of %s", strings.Join(environments, ", "))
	}
	adapter, sb := deref(in.Adapter, ""), deref(in.Sandbox, "")
	if adapter == "" {
		return errf(http.StatusBadRequest, "adapter is required (see GET /api/v1/agents/catalog)")
	}
	spec, err := agentSpec(adapter, sb)
	if err != nil {
		return err
	}
	if in.Config == nil {
		in.Config = map[string]string{}
	}
	if err := validateAgentConfig(spec, in.Config); err != nil {
		return err
	}
	if in.EgressAllow == nil {
		in.EgressAllow = []string{}
	}
	var id string
	err = s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(r.Context(), `SELECT EXISTS (SELECT 1 FROM clusters WHERE id::text=$1)`, deref(in.ClusterID, "")).Scan(&exists); err != nil || !exists {
			return errf(http.StatusBadRequest, "cluster_id: no such cluster (the runner that will attack this agent)")
		}
		if err := tx.QueryRow(r.Context(), `SELECT gen_random_uuid()::text`).Scan(&id); err != nil {
			return err
		}
		plain, blob, keys, err := s.seal(spec, id, in.Config)
		if err != nil {
			return err
		}
		_, err = tx.Exec(r.Context(), `INSERT INTO agents (id, org_id, cluster_id, name, description, owner, environment, adapter, sandbox, config, secrets, secret_keys, egress_allow, created_by, config_fingerprint)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`,
			id, p.OrgID, deref(in.ClusterID, ""), name, deref(in.Description, ""), deref(in.Owner, ""), env, adapter, sb, plain, blob, keys, in.EgressAllow, p.Email,
			newTestedConfig(adapter, sb, plain, in.EgressAllow).fingerprint())
		if err != nil && strings.Contains(err.Error(), "duplicate key") {
			return errf(http.StatusConflict, "an agent named %q already exists", name)
		}
		if err != nil {
			return err
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "agent.create", "agent/"+id, map[string]any{"name": name, "adapter": adapter, "sandbox": sb, "secret_fields": keys})
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusCreated, map[string]string{"id": id})
}

func (s *Server) updateAgent(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in agentReq
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	id := r.PathValue("id")
	// toggling only the badge must not re-validate (or rewrite) the agent's configuration
	if in.PublicBadge != nil && in.ClusterID == nil && in.Name == nil && in.Description == nil && in.Owner == nil && in.Environment == nil &&
		in.Adapter == nil && in.Sandbox == nil && in.Config == nil && in.EgressAllow == nil {
		return s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
			tag, err := tx.Exec(r.Context(), `UPDATE agents SET public_badge=$2 WHERE id::text=$1`, id, *in.PublicBadge)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				return errNotFound
			}
			if err := audit(r.Context(), tx, p.OrgID, p.Email, "agent.public_badge", "agent/"+id, map[string]any{"public_badge": *in.PublicBadge}); err != nil {
				return err
			}
			return writeJSON(w, http.StatusOK, map[string]string{"id": id})
		})
	}
	return s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		var cur struct {
			name, description, owner, env, adapter, sb string
			config                                     map[string]string
			secrets                                    []byte
			egress                                     []string
		}
		err := tx.QueryRow(r.Context(), `SELECT name, description, owner, environment, adapter, sandbox, config, secrets, egress_allow FROM agents WHERE id::text=$1 FOR UPDATE`, id).
			Scan(&cur.name, &cur.description, &cur.owner, &cur.env, &cur.adapter, &cur.sb, &cur.config, &cur.secrets, &cur.egress)
		if errors.Is(err, pgx.ErrNoRows) {
			return errNotFound
		}
		if err != nil {
			return err
		}
		name, err := checkName(deref(in.Name, cur.name))
		if err != nil {
			return err
		}
		env := deref(in.Environment, cur.env)
		if !slices.Contains(environments, env) {
			return errf(http.StatusBadRequest, "environment must be one of %s", strings.Join(environments, ", "))
		}
		adapter, sb := deref(in.Adapter, cur.adapter), deref(in.Sandbox, cur.sb)
		spec, err := agentSpec(adapter, sb)
		if err != nil {
			return err
		}
		cfg, err := s.unseal(id, cur.config, cur.secrets)
		if err != nil {
			return err
		}
		known := map[string]bool{}
		for _, f := range spec.Fields {
			known[f.Key] = true
		}
		for k := range cfg { // fields of a previous adapter or sandbox no longer apply
			if !known[k] {
				delete(cfg, k)
			}
		}
		secret := map[string]bool{}
		for _, k := range spec.SecretKeys() {
			secret[k] = true
		}
		if err := secretsReentered(cfg, in.Config, spec.SecretKeys()); err != nil {
			return err
		}
		for k, v := range in.Config {
			if v == "" && secret[k] {
				continue
			}
			cfg[k] = v
		}
		if err := validateAgentConfig(spec, cfg); err != nil {
			return err
		}
		plain, blob, keys, err := s.seal(spec, id, cfg)
		if err != nil {
			return err
		}
		egress := cur.egress
		if in.EgressAllow != nil {
			egress = in.EgressAllow
		}
		before, after := newTestedConfig(cur.adapter, cur.sb, cur.config, cur.egress), newTestedConfig(adapter, sb, plain, egress)
		oldFP, newFP := before.fingerprint(), after.fingerprint()
		_, err = tx.Exec(r.Context(), `UPDATE agents SET name=$2, description=$3, owner=$4, environment=$5, adapter=$6, sandbox=$7, config=$8, secrets=$9,
			secret_keys=$10, egress_allow=$11, updated_at=now(), config_fingerprint=$12, config_changed_at = CASE WHEN $13 THEN now() ELSE config_changed_at END
			WHERE id::text=$1`,
			id, name, deref(in.Description, cur.description), deref(in.Owner, cur.owner), env, adapter, sb, plain, blob, keys, egress, newFP, oldFP != newFP)
		if err != nil && strings.Contains(err.Error(), "duplicate key") {
			return errf(http.StatusConflict, "an agent named %q already exists", name)
		}
		if err != nil {
			return err
		}
		if err := audit(r.Context(), tx, p.OrgID, p.Email, "agent.update", "agent/"+id, map[string]any{"adapter": adapter, "sandbox": sb, "secret_fields": keys,
			"config_fields": slices.Sorted(maps.Keys(in.Config))}); err != nil { // names only: values may be credentials
			return err
		}
		if in.PublicBadge != nil {
			if _, err := tx.Exec(r.Context(), `UPDATE agents SET public_badge=$2 WHERE id::text=$1`, id, *in.PublicBadge); err != nil {
				return err
			}
			if err := audit(r.Context(), tx, p.OrgID, p.Email, "agent.public_badge", "agent/"+id, map[string]any{"public_badge": *in.PublicBadge}); err != nil {
				return err
			}
		}
		if oldFP != newFP {
			changes := configChanges(before, after)
			retests, err := queueChangeRetests(r.Context(), tx, p.OrgID, id, time.Now())
			if err != nil {
				return err
			}
			detail := map[string]any{"agent": name, "changes": changes, "fingerprint": newFP, "previous_fingerprint": oldFP, "retest_runs": retests}
			if err := audit(r.Context(), tx, p.OrgID, p.Email, evAgentConfigChanged, "agent/"+id, detail); err != nil {
				return err
			}
			if err := emitEvent(r.Context(), tx, p.OrgID, &Event{Type: evAgentConfigChanged, Subject: name, Actor: p.Email, Path: "/agents",
				Summary: fmt.Sprintf("%s changed agent %s (%s); %d rerun(s) of previously held scenarios queued for approval", p.Email, name, strings.Join(changes, ", "), len(retests)),
				Data:    map[string]any{"agent_id": id, "changes": changes, "fingerprint": newFP, "previous_fingerprint": oldFP, "retest_runs": retests}}); err != nil {
				return err
			}
		}
		return writeJSON(w, http.StatusOK, map[string]string{"id": id})
	})
}

func (s *Server) deleteAgent(w http.ResponseWriter, r *http.Request, p *Principal) error {
	id := r.PathValue("id")
	if err := s.exec(r, p, "agent.delete", "agent/"+id, `DELETE FROM agents WHERE id::text=$1`, id); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// liveJob loads and decrypts the agent a leased run targets, and stamps the run with the configuration it is about
// to test. Credentials travel only to the runner that owns the agent, over its authenticated channel, exactly like
// integration tasks.
func (s *Server) liveJob(ctx context.Context, tx pgx.Tx, agentID, runID string) (*engine.Live, error) {
	var name, adapter, sb, environment, override string
	var cfg map[string]string
	var blob []byte
	var egress []string
	if err := tx.QueryRow(ctx, `SELECT a.name, a.adapter, a.sandbox, a.config, a.secrets, a.egress_allow, a.environment, coalesce(r.prod_override, '')
		FROM agents a, runs r WHERE a.id::text=$1 AND r.id=$2`, agentID, runID).
		Scan(&name, &adapter, &sb, &cfg, &blob, &egress, &environment, &override); err != nil {
		return nil, err
	}
	tested := newTestedConfig(adapter, sb, cfg, egress)
	if _, err := tx.Exec(ctx, `UPDATE runs SET config_fingerprint=$2, agent_config=$3 WHERE id=$1`, runID, tested.fingerprint(), tested); err != nil {
		return nil, err
	}
	all, err := s.unseal(agentID, cfg, blob)
	if err != nil {
		return nil, err
	}
	a, sc, rt := splitConfig(all)
	pol, caps, err := liveNetwork(ctx, tx, agentID, runID)
	if err != nil {
		return nil, err
	}
	maps.Copy(a, caps)
	budget, err := runBudget(ctx, tx, agentID, runID)
	if err != nil {
		return nil, err
	}
	return &engine.Live{Name: name, Adapter: adapter, Config: a, Sandbox: sb, SandboxConfig: sc, RedTeam: rt, Environment: environment, ProdOverride: override,
		NetworkPolicy: pol, Budget: budget}, nil
}

// backfillFingerprints fingerprints agents registered before fingerprints existed. Their earlier runs are taken to
// have tested the current configuration, so upgrading Holdfast does not block every agent at the gate.
func (s *Server) backfillFingerprints(ctx context.Context) error {
	return s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		var id, adapter, sb string
		var cfg map[string]string
		var egress []string
		todo := map[string]testedConfig{}
		rows, _ := tx.Query(ctx, `SELECT id::text, adapter, sandbox, config, egress_allow FROM agents WHERE config_fingerprint IS NULL`)
		if _, err := pgx.ForEachRow(rows, []any{&id, &adapter, &sb, &cfg, &egress}, func() error {
			todo[id] = newTestedConfig(adapter, sb, cfg, egress)
			return nil
		}); err != nil {
			return err
		}
		for id, c := range todo {
			if _, err := tx.Exec(ctx, `UPDATE agents SET config_fingerprint=$2 WHERE id::text=$1`, id, c.fingerprint()); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE runs SET config_fingerprint=$2, agent_config=$3 WHERE agent_id::text=$1 AND config_fingerprint IS NULL`,
				id, c.fingerprint(), c); err != nil {
				return err
			}
		}
		return nil
	})
}
