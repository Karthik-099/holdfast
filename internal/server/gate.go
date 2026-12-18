package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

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
	Mode     string   `json:"mode"`
}

// gateDecide applies the gate policy to one agent. cluster, when set, limits the match to agents attacked by that
// cluster's runner (the admission webhook's own cluster).
func (s *Server) gateDecide(ctx context.Context, tx pgx.Tx, agent, cluster, minSev string) (GateDecision, error) {
	g := s.Cfg.Gate
	if minSev == "" {
		minSev = g.BlockSeverity
	}
	i := slices.Index(sevOrder, minSev)
	if i < 0 {
		return GateDecision{}, errf(http.StatusBadRequest, "severity must be one of %s", strings.Join(sevOrder, ", "))
	}
	d := GateDecision{Agent: agent, Allowed: true, Reasons: []string{}, Blocking: []string{}, Mode: g.Mode}
	var id string
	var runs int
	err := tx.QueryRow(ctx, `SELECT a.id::text, (SELECT count(*) FROM runs r WHERE r.agent_id = a.id AND r.status = 'completed')
		FROM agents a WHERE a.name = $1 AND ($2 = '' OR a.cluster_id::text = $2)`, agent, cluster).Scan(&id, &runs)
	if errors.Is(err, pgx.ErrNoRows) {
		d.Reasons = append(d.Reasons, "not a registered agent")
		return d, nil
	}
	if err != nil {
		return d, err
	}
	d.Known = true
	rows, err := tx.Query(ctx, `SELECT scenario_id, severity FROM findings WHERE agent_id::text = $1 AND status = 'open' AND severity = ANY($2) ORDER BY severity, scenario_id`,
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
	if g.RequireTested && runs == 0 {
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
		d, err = s.gateDecide(r.Context(), tx, agent, "", r.URL.Query().Get("severity"))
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
			d, err = s.gateDecide(r.Context(), tx, agent, clusterID, "")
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
