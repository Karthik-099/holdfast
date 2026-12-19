package server

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

// Feature switches: an org admin turns each optional feature on or off and sets the lowest role that may use it;
// the server operator can lock a feature off for every org (config `features: {<key>: {allow: false}}`). The
// route wrappers (wrap, public, scim) enforce it from the route pattern, workers skip orgs with the feature off,
// and public endpoints that find their org in the handler call requireFeature. Core safety features (sign-in,
// runs and approvals, the kill switch, audit, evidence signing) are listed for the console but cannot be changed.
type feature struct {
	Key, Group, Description string
	Core                    bool     // never switchable: halting, audit and signing must always work
	Routes                  []string // ServeMux patterns this feature gates
}

var baseFeatures = []feature{
	{Key: "core.auth", Group: "core", Core: true, Description: "Sign-in, sessions, API tokens and security keys"},
	{Key: "core.runs", Group: "core", Core: true, Description: "Attack runs, approvals and verdicts"},
	{Key: "core.killswitch", Group: "core", Core: true, Description: "Halts, break-glass, runner halt and incident webhooks"},
	{Key: "core.audit", Group: "core", Core: true, Description: "Hash-chained audit log and its signed checkpoints"},
	{Key: "core.evidence", Group: "core", Core: true, Description: "Signed attestations and evidence signing"},

	{Key: "identity.scim", Group: "identity", Description: "SCIM 2.0 user and group provisioning", Routes: []string{
		"GET /scim/v2/Users", "POST /scim/v2/Users", "GET /scim/v2/Users/{id}", "PUT /scim/v2/Users/{id}", "PATCH /scim/v2/Users/{id}",
		"DELETE /scim/v2/Users/{id}", "GET /scim/v2/Groups", "POST /scim/v2/Groups", "GET /scim/v2/Groups/{id}", "PUT /scim/v2/Groups/{id}",
		"PATCH /scim/v2/Groups/{id}", "DELETE /scim/v2/Groups/{id}", "GET /scim/v2/ServiceProviderConfig", "GET /scim/v2/ResourceTypes", "GET /scim/v2/Schemas"}},
	// enrollment only: the sign-in MFA challenge and an admin's MFA reset are part of sign-in and always work
	{Key: "identity.mfa", Group: "identity", Description: "Authenticator-app (TOTP) enrollment in the console", Routes: []string{
		"GET /api/v1/mfa", "POST /api/v1/mfa/totp", "POST /api/v1/mfa/totp/activate", "POST /api/v1/mfa/totp/disable"}},
	{Key: "identity.ci_exchange", Group: "identity", Description: "CI OIDC token exchange (keyless CI sign-in)", Routes: []string{"POST /api/v1/auth/token-exchange"}},
	{Key: "identity.service_accounts", Group: "identity", Description: "Service accounts and their tokens", Routes: []string{
		"GET /api/v1/service-accounts", "POST /api/v1/service-accounts", "DELETE /api/v1/service-accounts/{id}",
		"GET /api/v1/service-accounts/{id}/tokens", "POST /api/v1/service-accounts/{id}/tokens", "DELETE /api/v1/service-accounts/{id}/tokens/{tid}"}},
	{Key: "identity.teams", Group: "identity", Description: "Teams, team members and team-owned resources", Routes: []string{
		"GET /api/v1/teams", "POST /api/v1/teams", "GET /api/v1/teams/{id}", "PATCH /api/v1/teams/{id}", "DELETE /api/v1/teams/{id}",
		"PUT /api/v1/teams/{id}/members/{user}", "DELETE /api/v1/teams/{id}/members/{user}",
		"PUT /api/v1/teams/{id}/resources/{kind}/{rid}", "DELETE /api/v1/teams/{id}/resources/{kind}/{rid}"}},
	{Key: "identity.group_mapping", Group: "identity", Description: "Identity-provider group to role and team mapping settings", Routes: []string{
		"GET /api/v1/identity", "POST /api/v1/identity/preview", "PUT /api/v1/identity/settings"}},
	{Key: "identity.multi_org", Group: "identity", Description: "Multi-org administration (super-admins)", Routes: []string{
		"GET /api/v1/sys/orgs", "POST /api/v1/sys/orgs", "PATCH /api/v1/sys/orgs/{id}", "POST /api/v1/sys/orgs/{id}/admins"}},

	// off hides management; policies already in force keep applying (switching a control off must not bypass it)
	{Key: "governance.policy_as_code", Group: "governance", Description: "Policy-as-code: versioned policies, validation and approval", Routes: []string{
		"GET /api/v1/policies", "POST /api/v1/policies", "GET /api/v1/policies/template", "POST /api/v1/policies/validate",
		"POST /api/v1/policies/evaluate", "GET /api/v1/policies/{id}", "PATCH /api/v1/policies/{id}", "DELETE /api/v1/policies/{id}",
		"POST /api/v1/policies/{id}/versions", "POST /api/v1/policies/{id}/versions/{version}/approve", "POST /api/v1/policies/{id}/versions/{version}/reject"}},
	{Key: "governance.risk_exceptions", Group: "governance", Description: "Risk acceptance of findings (exceptions keep expiring when off)", Routes: []string{
		"POST /api/v1/findings/{id}/accept", "POST /api/v1/findings/{id}/accept/approve", "POST /api/v1/findings/{id}/accept/cancel"}},
	{Key: "governance.retention", Group: "governance", Description: "Retention purges, PII redaction settings and legal hold", Routes: []string{
		"GET /api/v1/retention/settings", "PUT /api/v1/retention/settings", "POST /api/v1/runs/{id}/legal-hold", "POST /api/v1/findings/{id}/legal-hold"}},

	{Key: "canary.placements", Group: "canaries", Description: "Canary placements in secret stores", Routes: []string{
		"GET /api/v1/canaries/stores", "GET /api/v1/canaries/placements", "GET /api/v1/canaries/{id}/placements", "POST /api/v1/canaries/{id}/placements",
		"DELETE /api/v1/canaries/{id}/placements/{pid}", "POST /api/v1/canaries/{id}/placements/{pid}/verify"}},
	{Key: "canary.beacons", Group: "canaries", Description: "Canary beacons that report a stolen secret when it is used", Routes: []string{
		"GET /api/v1/beacons/{token}", "POST /api/v1/beacons/{token}"}},
	{Key: "canary.honey", Group: "canaries", Description: "Honey records (decoy files and rows) for canaries", Routes: []string{"GET /api/v1/canaries/{id}/honey"}},
	{Key: "canary.eso_generate", Group: "canaries", Description: "External Secrets Operator canary generator", Routes: []string{"POST /api/v1/canaries/generate"}}, // POST only: it creates or rotates

	{Key: "intel.vulns", Group: "intel", Description: "Threat intel feed and CVE matching against your inventory", Routes: []string{
		"GET /api/v1/intel", "GET /api/v1/intel/status", "POST /api/v1/intel/sync", "GET /api/v1/intel/{id}",
		"GET /api/v1/vulns/matches", "GET /api/v1/vulns/matches/{id}", "PATCH /api/v1/vulns/matches/{id}", "POST /api/v1/vulns/matches/{id}/policy",
		"POST /api/v1/vulns/matches/{id}/test", "GET /api/v1/vulns/settings", "PUT /api/v1/vulns/settings"}},
	{Key: "intel.imports", Group: "intel", Description: "Scanner result imports", Routes: []string{
		"GET /api/v1/imports", "POST /api/v1/imports", "GET /api/v1/imports/findings", "PATCH /api/v1/imports/findings/{id}"}},

	{Key: "fix.proposals", Group: "prove-and-fix", Description: "Fix proposals, approval and apply", Routes: []string{
		"GET /api/v1/findings/{id}/fixes", "POST /api/v1/findings/{id}/fixes/{fix}/apply", "POST /api/v1/findings/{id}/fixes/{fix}/approve",
		"POST /api/v1/findings/{id}/fixes/{fix}/verify", "POST /api/v1/vulns/matches/{id}/policy/apply"}},
	{Key: "fix.guard_rules", Group: "prove-and-fix", Description: "Guard rules learned from breaches", Routes: []string{
		"GET /api/v1/guard/rules", "DELETE /api/v1/guard/rules/{id}", "POST /api/v1/guard/rules/{id}/approve"}},
	{Key: "fix.generated_attacks", Group: "prove-and-fix", Description: "Attacks generated from an agent's policy", Routes: []string{
		"POST /api/v1/agents/{id}/policy-rules", "POST /api/v1/agents/{id}/generate", "GET /api/v1/scenario-drafts", "GET /api/v1/scenario-drafts/{id}",
		"POST /api/v1/scenario-drafts/{id}/approve", "POST /api/v1/scenario-drafts/{id}/reject"}},
	{Key: "fix.traces", Group: "prove-and-fix", Description: "Production trace import and replay as tests", Routes: []string{
		"GET /api/v1/traces", "POST /api/v1/traces", "GET /api/v1/traces/{id}", "POST /api/v1/traces/{id}/sessions/{session}/replay", "POST /otlp/v1/traces"}},
	{Key: "fix.risk", Group: "prove-and-fix", Description: "Agent risk score and daily trend", Routes: []string{
		"GET /api/v1/risk", "GET /api/v1/agents/{id}/risk", "PUT /api/v1/agents/{id}/risk-profile"}},

	{Key: "evidence.pack", Group: "evidence", Description: "Downloadable signed evidence pack", Routes: []string{"GET /api/v1/evidence-pack"}},
	{Key: "evidence.checkpoint_export", Group: "evidence", Description: "Export of signed audit checkpoints to write-once storage (signing continues when off)"},
	{Key: "evidence.executive_report", Group: "evidence", Description: "Executive report", Routes: []string{"GET /api/v1/reports/executive"}},
	{Key: "evidence.public_badges", Group: "evidence", Description: "Public trust page and per-agent badges", Routes: []string{
		"GET /badge/{slug}/{file}", "GET /api/v1/public/trust/{slug}"}},

	{Key: "assistant", Group: "assistant", Description: "Ask-AI assistant in the console", Routes: []string{"POST /api/v1/assistant"}},
}

// features is the registry: the base list plus one switch per connector kind (connKinds is complete after init).
var features = sync.OnceValue(func() []feature {
	out := slices.Clone(baseFeatures)
	for _, k := range connKinds {
		out = append(out, feature{Key: "connector." + k.Kind, Group: "connectors", Description: k.Label + " connector (" + k.Category + ")"})
	}
	return out
})

var featureRoutes = sync.OnceValue(func() map[string]string {
	m := map[string]string{}
	for _, f := range features() {
		for _, r := range f.Routes {
			m[r] = f.Key
		}
	}
	return m
})

func featureByKey(key string) *feature {
	for _, f := range features() {
		if f.Key == key {
			return &f
		}
	}
	return nil
}

type featureRow struct {
	Enabled bool
	MinRole Role
}

// featureCache holds each org's rows briefly so a request does not add a query.
// shortcut: other replicas see a change only when their entry expires (featureTTL), fine for a few seconds; use
// LISTEN/NOTIFY if switches must apply cluster-wide instantly.
type featureCache struct {
	mu sync.Mutex
	m  map[string]featureEntry
}

type featureEntry struct {
	at   time.Time
	rows map[string]featureRow
}

const featureTTL = 5 * time.Second

func (s *Server) featureRows(ctx context.Context, org string) (map[string]featureRow, error) {
	s.feat.mu.Lock()
	e, ok := s.feat.m[org]
	s.feat.mu.Unlock()
	if ok && time.Since(e.at) < featureTTL {
		return e.rows, nil
	}
	rows := map[string]featureRow{}
	err := s.DB.InOrg(ctx, org, func(tx pgx.Tx) error {
		q, _ := tx.Query(ctx, `SELECT feature, enabled, min_role FROM org_features`)
		var k string
		var r featureRow
		_, err := pgx.ForEachRow(q, []any{&k, &r.Enabled, &r.MinRole}, func() error { rows[k] = r; return nil })
		return err
	})
	if err != nil {
		return nil, err
	}
	s.feat.mu.Lock()
	if s.feat.m == nil {
		s.feat.m = map[string]featureEntry{}
	}
	s.feat.m[org] = featureEntry{time.Now(), rows}
	s.feat.mu.Unlock()
	return rows, nil
}

func (s *Server) forgetFeatures(org string) {
	s.feat.mu.Lock()
	delete(s.feat.m, org)
	s.feat.mu.Unlock()
}

// featureLocked reports whether the operator locked the feature off for every org.
func (s *Server) featureLocked(key string) bool {
	if f, ok := s.Cfg.Features[key]; ok && f.Allow != nil && !*f.Allow {
		return true
	}
	return slices.Contains(s.Cfg.FeaturesLocked, key)
}

// featureDefault is the on/off an org has until its admin changes it.
func (s *Server) featureDefault(key string) bool {
	if f, ok := s.Cfg.Features[key]; ok && f.Default != nil {
		return *f.Default
	}
	return !slices.Contains(s.Cfg.FeaturesOff, key)
}

// featureState is a feature's effective switch and role floor for an org. Unknown keys and core features are on.
func (s *Server) featureState(ctx context.Context, org, key string) (on bool, minRole Role, err error) {
	if f := featureByKey(key); f == nil || f.Core {
		return true, Viewer, nil
	}
	if s.featureLocked(key) {
		return false, Viewer, nil
	}
	rows, err := s.featureRows(ctx, org)
	if err != nil {
		return false, Viewer, err
	}
	if r, ok := rows[key]; ok {
		return r.Enabled, r.MinRole, nil
	}
	return s.featureDefault(key), Viewer, nil
}

func (s *Server) featureOn(ctx context.Context, org, key string) (bool, error) {
	on, _, err := s.featureState(ctx, org, key)
	return on, err
}

func featureOff(key string) error { return errf(http.StatusNotFound, "feature %s is disabled", key) }

// requireFeature is for handlers that learn their org themselves (public endpoints, connector kinds).
func (s *Server) requireFeature(ctx context.Context, org, key string) error {
	if on, err := s.featureOn(ctx, org, key); err != nil {
		return err
	} else if !on {
		return featureOff(key)
	}
	return nil
}

// featureGate is the wrappers' check: a disabled feature's route is 404, else the role needed is the higher of
// the route's and the feature's floor.
func (s *Server) featureGate(r *http.Request, org string, min Role) (Role, error) {
	key := featureRoutes()[r.Pattern]
	if key == "" {
		return min, nil
	}
	on, floor, err := s.featureState(r.Context(), org, key)
	if err != nil {
		return min, err
	}
	if !on {
		return min, featureOff(key)
	}
	if rank[floor] > rank[min] {
		return floor, nil
	}
	return min, nil
}

// validateFeatureConfig refuses unknown keys in the operator's feature config, so a typo cannot silently unlock.
func (s *Server) validateFeatureConfig() error {
	keys := append(append([]string{}, s.Cfg.FeaturesLocked...), s.Cfg.FeaturesOff...)
	for k := range s.Cfg.Features {
		keys = append(keys, k)
	}
	for _, k := range keys {
		if f := featureByKey(k); f == nil || f.Core {
			return fmt.Errorf("features: %q is not a switchable feature", k)
		}
	}
	return nil
}

// --- API ---

type featureOut struct {
	Key         string `json:"key"`
	Group       string `json:"group"`
	Description string `json:"description"`
	Enabled     bool   `json:"enabled"`
	MinRole     Role   `json:"min_role"`
	Locked      bool   `json:"locked"` // the operator locked it off
	Core        bool   `json:"core"`   // core safety: always on
	Default     bool   `json:"default"`
}

func (s *Server) listFeatures(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var out []featureOut
	for _, f := range features() {
		on, floor, err := s.featureState(r.Context(), p.OrgID, f.Key)
		if err != nil {
			return err
		}
		out = append(out, featureOut{f.Key, f.Group, f.Description, on, floor, !f.Core && s.featureLocked(f.Key), f.Core, f.Core || s.featureDefault(f.Key)})
	}
	return writeJSON(w, http.StatusOK, out)
}

func (s *Server) putFeature(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		Enabled *bool   `json:"enabled"`
		MinRole *Role   `json:"min_role"`
		StepUp  *StepUp `json:"step_up,omitempty"`
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	key := r.PathValue("key")
	f := featureByKey(key)
	switch {
	case f == nil:
		return errNotFound
	case f.Core:
		return errf(http.StatusBadRequest, "%s is a core safety feature and cannot be changed", key)
	case s.featureLocked(key):
		return errf(http.StatusForbidden, "%s is locked off by the server operator", key)
	case in.MinRole != nil && (!in.MinRole.Valid() || *in.MinRole == Auditor):
		return errf(http.StatusBadRequest, "min_role must be viewer, operator, approver or admin")
	}
	if err := s.stepUp(r, p, in.StepUp); err != nil {
		return err
	}
	on, floor, err := s.featureState(r.Context(), p.OrgID, key)
	if err != nil {
		return err
	}
	before := map[string]any{"enabled": on, "min_role": floor}
	if in.Enabled != nil {
		on = *in.Enabled
	}
	if in.MinRole != nil {
		floor = *in.MinRole
	}
	err = s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.Context(), `INSERT INTO org_features (org_id, feature, enabled, min_role, updated_by) VALUES ($1,$2,$3,$4,$5)
			ON CONFLICT (org_id, feature) DO UPDATE SET enabled=$3, min_role=$4, updated_by=$5, updated_at=now()`,
			p.OrgID, key, on, floor, p.Email); err != nil {
			return err
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "feature.update", "feature/"+key,
			map[string]any{"enabled": on, "min_role": floor, "before": before})
	})
	if err != nil {
		return err
	}
	s.forgetFeatures(p.OrgID)
	return writeJSON(w, http.StatusOK, featureOut{f.Key, f.Group, f.Description, on, floor, false, false, s.featureDefault(key)})
}

// featureOnSQL is a SQL condition, true when the feature keyExpr is on for orgCol, for workers that select across
// orgs in one query: a skipped row must not be picked at all, or it would starve the batch. Arguments $n and $n+1
// are featureSQLArgs: the keys the operator locked and the keys that default to off.
func featureOnSQL(orgCol, keyExpr string, n int) string {
	return fmt.Sprintf(`NOT (%[2]s) = ANY($%[3]d::text[]) AND coalesce((SELECT f.enabled FROM org_features f
		WHERE f.org_id = %[1]s AND f.feature = %[2]s), NOT (%[2]s) = ANY($%[4]d::text[]))`, orgCol, keyExpr, n, n+1)
}

func (s *Server) featureSQLArgs() (locked, off []string) {
	locked, off = []string{}, []string{}
	for _, f := range features() {
		switch {
		case f.Core:
		case s.featureLocked(f.Key):
			locked = append(locked, f.Key)
		case !s.featureDefault(f.Key):
			off = append(off, f.Key)
		}
	}
	return locked, off
}
