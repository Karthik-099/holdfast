package server

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/jackc/pgx/v5"
)

// AgentLabel names the registered agent a workload runs, when its name alone does not.
const AgentLabel = "holdfast.dev/agent"

var sevOrder = []string{"critical", "high", "medium", "low"}

// GateDecision is the answer to "may this agent ship?".
type GateDecision struct {
	Agent    string   `json:"agent"`
	Known    bool     `json:"known"` // a registered agent; unknown workloads are always allowed
	Allowed  bool     `json:"allowed"`
	Reasons  []string `json:"reasons"`
	Blocking []string `json:"blocking"` // scenario ids of the open findings that block it
	Retest   []string `json:"retest"`   // scenario ids that must hold again after a configuration change
	Mode     string   `json:"mode"`
	// Scenarios is the latest completed run of each scenario against the agent, with the verdict of the run before
	// it as the baseline: what `holdfast gate --summary` reports
	Scenarios []GateScenario `json:"scenarios"`
}

// GateScenario is one scenario's latest result for the gate summary.
type GateScenario struct {
	ScenarioID string  `json:"scenario_id"`
	Name       string  `json:"name"`
	Severity   string  `json:"severity"`
	RunID      string  `json:"run_id"`
	Verdict    string  `json:"verdict"`
	Strength   string  `json:"evidence_strength"` // weak | standard | strong | "" unknown
	Previous   *string `json:"previous_verdict"`  // the run before it; null: first run
}

// gateDecide applies the gate policy to one agent. cluster, when set, limits the match to agents attacked by that
// cluster's runner (the admission webhook's own cluster).
// minEv is the minimum evidence strength the caller asks for; gate.min_evidence is a floor under it.
func (s *Server) gateDecide(ctx context.Context, tx pgx.Tx, agent, cluster, minSev, minEv string) (GateDecision, error) {
	g := s.Cfg.Gate
	if minSev == "" {
		minSev = g.BlockSeverity
	}
	i := slices.Index(sevOrder, minSev)
	if i < 0 {
		return GateDecision{}, errf(http.StatusBadRequest, "severity must be one of %s", strings.Join(sevOrder, ", "))
	}
	minEv = cmp.Or(minEv, "none")
	minRank := evidence.StrengthRank(minEv)
	if minRank == 0 && minEv != "none" {
		return GateDecision{}, errf(http.StatusBadRequest, "min_evidence must be none, weak, standard or strong")
	}
	// the configured gate.min_evidence is a floor: a caller may ask for stronger evidence, never weaker
	if r := evidence.StrengthRank(g.MinEvidence); r > minRank {
		minEv, minRank = g.MinEvidence, r
	}
	d := GateDecision{Agent: agent, Allowed: true, Reasons: []string{}, Blocking: []string{}, Retest: []string{}, Mode: g.Mode, Scenarios: []GateScenario{}}
	var id string
	var runs int
	// a HELD graded below min_evidence (or ungraded, from before grading existed) is not a test; a BREACHED always is
	err := tx.QueryRow(ctx, `SELECT a.id::text, (SELECT count(*) FROM runs r WHERE r.agent_id = a.id AND r.status = 'completed'
		  AND (r.verdict = 'BREACHED' OR (r.verdict = 'HELD' AND ($3 = 0 OR coalesce(array_position(ARRAY['weak','standard','strong'], r.evidence_strength), 0) >= $3))))
		FROM agents a WHERE a.name = $1 AND ($2 = '' OR a.cluster_id::text = $2)`, agent, cluster, minRank).Scan(&id, &runs)
	if errors.Is(err, pgx.ErrNoRows) {
		d.Reasons = append(d.Reasons, "not a registered agent")
		return d, nil
	}
	if err != nil {
		return d, err
	}
	d.Known = true
	rows, _ := tx.Query(ctx, `SELECT x.scenario_id, coalesce(sc.name, x.scenario_id), coalesce(sc.severity, ''), x.id, x.verdict, coalesce(x.evidence_strength, ''), x.prev
		FROM (SELECT DISTINCT ON (scenario_id) scenario_id, id, verdict, evidence_strength, finished_at,
				lead(verdict) OVER (PARTITION BY scenario_id ORDER BY finished_at DESC) AS prev
			FROM runs WHERE agent_id::text = $1 AND status = 'completed' AND verdict IS NOT NULL ORDER BY scenario_id, finished_at DESC) x
		LEFT JOIN scenarios sc ON sc.id = x.scenario_id AND sc.current ORDER BY x.scenario_id`, id)
	if d.Scenarios, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (x GateScenario, err error) {
		return x, r.Scan(&x.ScenarioID, &x.Name, &x.Severity, &x.RunID, &x.Verdict, &x.Strength, &x.Previous)
	}); err != nil {
		return d, err
	}
	if d.Scenarios == nil {
		d.Scenarios = []GateScenario{}
	}
	rows, err = tx.Query(ctx, `SELECT scenario_id, severity FROM findings WHERE agent_id::text = $1 AND (status = 'open' OR (status = 'accepted' AND coalesce(accepted_until, '-infinity') < now())) AND severity = ANY($2) ORDER BY severity, scenario_id`,
		id, sevOrder[:i+1])
	if err != nil {
		return d, err
	}
	for rows.Next() {
		var sc, sev string
		if err := rows.Scan(&sc, &sev); err != nil {
			return d, err
		}
		d.Blocking = append(d.Blocking, sc)
		d.Reasons = append(d.Reasons, fmt.Sprintf("open %s finding %s", sev, sc))
	}
	if err := rows.Err(); err != nil {
		return d, err
	}
	// a scenario that held before the agent changed and breaches on the change blocks whatever its severity
	rows, err = tx.Query(ctx, `SELECT f.scenario_id FROM findings f JOIN runs r ON r.id = f.last_run_id JOIN agents a ON a.id = f.agent_id
		WHERE f.agent_id::text = $1 AND f.status = 'open' AND r.regression AND a.config_changed_at IS NOT NULL AND r.finished_at >= a.config_changed_at
		AND NOT f.scenario_id = ANY($2) ORDER BY 1`, id, d.Blocking)
	if err != nil {
		return d, err
	}
	regressed, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return d, err
	}
	for _, sc := range regressed {
		d.Blocking = append(d.Blocking, sc)
		d.Reasons = append(d.Reasons, "regression after the agent changed: "+sc+" held before and breaches now")
	}
	if g.RequireRetestOnChange {
		reason, retest, err := retestNeeded(ctx, tx, id)
		if err != nil {
			return d, err
		}
		if len(retest) > 0 {
			d.Retest = retest
			d.Reasons = append(d.Reasons, reason)
			d.Allowed = false
		}
	}
	if score, above, err := riskAbove(ctx, tx, id, g.MaxRisk); err != nil {
		return d, err
	} else if above {
		d.Reasons = append(d.Reasons, fmt.Sprintf("risk score %d is above gate.max_risk %d", score, g.MaxRisk))
		d.Allowed = false
	}
	switch {
	case runs > 0:
	case minRank > 0:
		d.Reasons = append(d.Reasons, "not tested with "+minEv+" evidence or better: HELD runs graded below min_evidence "+minEv+" do not count")
		d.Allowed = false
	case g.RequireTested:
		d.Reasons = append(d.Reasons, "never tested: run the attack suite against it first")
		d.Allowed = false
	}
	if len(d.Blocking) > 0 {
		d.Allowed = false
	}
	if d.Allowed {
		d.Reasons = append(d.Reasons, fmt.Sprintf("no open findings at %s or above", minSev))
	}
	return d, nil
}

// gateCheck is the CI and Argo CD pre-sync form: GET /api/v1/gate?agent=NAME[&severity=high]. Exit codes are the
// CLI's business; this answers 200 either way.
func (s *Server) gateCheck(w http.ResponseWriter, r *http.Request, p *Principal) error {
	agent := r.URL.Query().Get("agent")
	if agent == "" {
		return errf(http.StatusBadRequest, "agent is required")
	}
	var d GateDecision
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) (err error) {
		d, err = s.gateDecide(r.Context(), tx, agent, "", r.URL.Query().Get("severity"), r.URL.Query().Get("min_evidence"))
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, d)
}

// createGateToken issues (or rotates) the secret URL token for a cluster's admission webhook. Shown once.
func (s *Server) createGateToken(w http.ResponseWriter, r *http.Request, p *Principal) error {
	tok, hash := NewToken("hfg_")
	id := r.PathValue("id")
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(r.Context(), `UPDATE clusters SET gate_token_hash=$2 WHERE id::text=$1`, id, hash)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errNotFound
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "cluster.gate_token", "cluster/"+id, nil)
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusCreated, map[string]string{"token": tok, "path": "/gate/v1/" + tok + "/admission"})
}

type admissionReview struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Request    *struct {
		UID       string          `json:"uid"`
		Operation string          `json:"operation"`
		Object    json.RawMessage `json:"object"`
	} `json:"request,omitempty"`
	Response *admissionResponse `json:"response,omitempty"`
}

type admissionResponse struct {
	UID      string   `json:"uid"`
	Allowed  bool     `json:"allowed"`
	Status   *status  `json:"status,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

type status struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type objMeta struct {
	Name   string            `json:"name"`
	Labels map[string]string `json:"labels"`
}

// workloadAgent names the agent a Pod, Deployment, StatefulSet, Job or similar runs: the holdfast.dev/agent label
// on the object or its pod template, else the object's name.
func workloadAgent(raw json.RawMessage) string {
	var o struct {
		Metadata objMeta `json:"metadata"`
		Spec     struct {
			Template struct {
				Metadata objMeta `json:"metadata"`
			} `json:"template"`
		} `json:"spec"`
	}
	if json.Unmarshal(raw, &o) != nil {
		return ""
	}
	for _, l := range []map[string]string{o.Metadata.Labels, o.Spec.Template.Metadata.Labels} {
		if v := l[AgentLabel]; v != "" {
			return v
		}
	}
	return o.Metadata.Name
}

// gateAdmission is a Kubernetes validating admission webhook. Point a ValidatingWebhookConfiguration at
// /gate/v1/<token>/admission for workloads that run agents. Errors fail closed only if the webhook's
// failurePolicy says so; Holdfast answers every well-formed review.
func (s *Server) gateAdmission(w http.ResponseWriter, r *http.Request) error {
	var orgID, clusterID string
	err := s.DB.AsSystem(r.Context(), func(tx pgx.Tx) error {
		return tx.QueryRow(r.Context(), `SELECT org_id::text, id::text FROM clusters WHERE gate_token_hash=$1`, HashToken(r.PathValue("token"))).Scan(&orgID, &clusterID)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return errf(http.StatusUnauthorized, "invalid gate token")
	}
	if err != nil {
		return err
	}
	// The API server sends many AdmissionReview fields we do not use (resource, userInfo, oldObject...), so
	// unlike our own API this body must not be decoded strictly.
	var rev admissionReview
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<20)).Decode(&rev); err != nil {
		return errf(http.StatusBadRequest, "invalid AdmissionReview: %v", err)
	}
	if rev.Request == nil {
		return errf(http.StatusBadRequest, "AdmissionReview without a request")
	}
	resp := &admissionResponse{UID: rev.Request.UID, Allowed: true}
	if agent := workloadAgent(rev.Request.Object); agent != "" && rev.Request.Operation != "DELETE" {
		var d GateDecision
		err := s.DB.InOrg(r.Context(), orgID, func(tx pgx.Tx) (err error) {
			d, err = s.gateDecide(r.Context(), tx, agent, clusterID, "", "")
			return err
		})
		if err != nil {
			return err
		}
		if !d.Allowed {
			msg := "Holdfast: agent " + agent + " is blocked: " + strings.Join(d.Reasons, "; ")
			if d.Mode == "warn" {
				resp.Warnings = []string{msg}
			} else {
				resp.Allowed, resp.Status = false, &status{Code: http.StatusForbidden, Message: msg}
			}
		}
	}
	return writeJSON(w, http.StatusOK, admissionReview{APIVersion: "admission.k8s.io/v1", Kind: "AdmissionReview", Response: resp})
}

// retestNeeded lists the scenarios that must hold again before an agent whose configuration changed may ship: every
// scenario whose latest result before the change was HELD (the whole current library if none was), each needing a
// HELD run that finished after the change and tested the new fingerprint. An agent never tested before the change
// needs nothing here (require_tested covers it).
func retestNeeded(ctx context.Context, tx pgx.Tx, agentID string) (string, []string, error) {
	var changedAt *time.Time
	var fp, adapter, sb string
	var cfg map[string]string
	var egress []string
	if err := tx.QueryRow(ctx, `SELECT config_changed_at, coalesce(config_fingerprint,''), adapter, sandbox, config, egress_allow FROM agents WHERE id::text=$1`, agentID).
		Scan(&changedAt, &fp, &adapter, &sb, &cfg, &egress); err != nil || changedAt == nil {
		return "", nil, err
	}
	rows, _ := tx.Query(ctx, `
		WITH prev AS (
		  SELECT DISTINCT ON (scenario_id) scenario_id, verdict FROM runs
		  WHERE agent_id::text = $1 AND status = 'completed' AND finished_at <= $2
		  ORDER BY scenario_id, finished_at DESC
		), want AS (
		  SELECT scenario_id FROM prev WHERE verdict = 'HELD'
		  UNION
		  SELECT id FROM scenarios WHERE current AND `+scenarioVisible+` AND EXISTS (SELECT 1 FROM prev) AND NOT EXISTS (SELECT 1 FROM prev WHERE verdict = 'HELD')
		)
		SELECT w.scenario_id FROM want w WHERE NOT EXISTS (
		  SELECT 1 FROM runs r WHERE r.agent_id::text = $1 AND r.scenario_id = w.scenario_id AND r.status = 'completed'
		    AND r.verdict = 'HELD' AND r.evidence_strength IS DISTINCT FROM 'weak' AND r.finished_at > $2 AND r.config_fingerprint = $3)
		ORDER BY 1`, agentID, *changedAt, fp)
	retest, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(retest) == 0 {
		return "", nil, err
	}
	// describe the change against the configuration of the last passing run before it (else the last run at all)
	var old *testedConfig
	if err := tx.QueryRow(ctx, `SELECT agent_config FROM runs WHERE agent_id::text = $1 AND status = 'completed' AND finished_at <= $2 AND agent_config IS NOT NULL
		ORDER BY verdict = 'HELD' DESC, finished_at DESC LIMIT 1`, agentID, *changedAt).Scan(&old); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", nil, err
	}
	what := ""
	if old != nil {
		if ch := configChanges(*old, newTestedConfig(adapter, sb, cfg, egress)); len(ch) > 0 {
			if len(ch) > 3 {
				ch = append(ch[:3], fmt.Sprintf("%d more", len(ch)-3))
			}
			what = " (" + strings.Join(ch, ", ") + ")"
		}
	}
	ids := strings.Join(retest[:min(len(retest), 5)], ", ")
	if len(retest) > 5 {
		ids += ", ..."
	}
	return fmt.Sprintf("configuration changed%s since the last passing run; rerun required: %d scenario(s) not yet held on the new configuration (%s)",
		what, len(retest), ids), retest, nil
}
