package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
)

// Prompt and model change regression. When an agent's tested configuration changes (system prompt, model name,
// adapter, sandbox, egress: the config fingerprint) or its model server reports new weights (the signed model
// digest), Holdfast queues a rerun of every scenario that was HELD for it, through the normal approval flow. Until
// those hold again on the new configuration the agent shows as changed since last test (Agent.Retest, the same list
// the deployment gate demands with gate.require_retest_on_change), and a BREACHED among them is a regression that
// opens a finding and fails the gate for that agent whatever its severity.

// changeRetestBy is who the automatic change reruns are requested by.
const changeRetestBy = "holdfast:change-regression"

// queueChangeRetests requests reruns of the scenarios whose latest completed run before since was HELD, skipping
// those already pending or run since. It returns the new run ids.
func queueChangeRetests(ctx context.Context, tx pgx.Tx, orgID, agentID string, since time.Time) ([]string, error) {
	rows, _ := tx.Query(ctx, `SELECT p.scenario_id FROM (
		  SELECT DISTINCT ON (scenario_id) scenario_id, verdict FROM runs
		  WHERE agent_id::text = $1 AND status = 'completed' AND finished_at < $2 ORDER BY scenario_id, finished_at DESC) p
		JOIN scenarios s ON s.id = p.scenario_id AND s.current AND `+scenarioVisible+`
		WHERE p.verdict = 'HELD' AND NOT EXISTS (SELECT 1 FROM runs r WHERE r.agent_id::text = $1 AND r.scenario_id = p.scenario_id
		  AND (r.status IN ('awaiting_approval', 'approved', 'running') OR r.finished_at >= $2))
		ORDER BY 1 LIMIT 100`, agentID, since)
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(ids) == 0 {
		return []string{}, err
	}
	req := createRunsReq{AgentID: agentID, ScenarioIDs: ids}
	if err := resolveAgent(ctx, tx, &req); err != nil {
		return nil, err
	}
	return insertRuns(ctx, tx, orgID, &req, changeRetestBy, "awaiting_approval", nil, nil)
}

// fillRetest sets Retest on agents changed since they were last tested.
func (s *Server) fillRetest(ctx context.Context, orgID string, agents []Agent) error {
	return s.DB.InOrg(ctx, orgID, func(tx pgx.Tx) error {
		for i := range agents {
			agents[i].Retest = []string{}
			if agents[i].ConfigChangedAt == nil {
				continue
			}
			_, retest, err := retestNeeded(ctx, tx, agents[i].ID)
			if err != nil {
				return err
			}
			if retest != nil {
				agents[i].Retest = retest
			}
		}
		return nil
	})
}

// AgentChange is one entry of an agent's change log, with the reruns it queued and how they ended.
type AgentChange struct {
	At          time.Time        `json:"at"`
	Actor       string           `json:"actor"`
	Kind        string           `json:"kind"` // config | model
	Changes     []string         `json:"changes"`
	Fingerprint string           `json:"fingerprint,omitempty"`
	Retests     []AgentChangeRun `json:"retests"`
}

// AgentChangeRun is a rerun a change queued.
type AgentChangeRun struct {
	RunID      string  `json:"run_id"`
	ScenarioID string  `json:"scenario_id"`
	Status     string  `json:"status"`
	Verdict    *string `json:"verdict"`
}

// listAgentChanges is GET /api/v1/agents/{id}/changes: configuration and model changes, newest first.
func (s *Server) listAgentChanges(w http.ResponseWriter, r *http.Request, p *Principal) error {
	out := []AgentChange{}
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		rows, _ := tx.Query(r.Context(), `SELECT at, actor, action, detail FROM audit_log WHERE object = 'agent/' || $1
			AND action IN ('`+evAgentConfigChanged+`', 'agent.model_changed') ORDER BY id DESC LIMIT 100`, r.PathValue("id"))
		var at time.Time
		var actor, action string
		var detail []byte
		if _, err := pgx.ForEachRow(rows, []any{&at, &actor, &action, &detail}, func() error {
			var d struct {
				Changes     []string `json:"changes"`
				Fingerprint string   `json:"fingerprint"`
				RetestRuns  []string `json:"retest_runs"`
			}
			_ = json.Unmarshal(detail, &d)
			c := AgentChange{At: at, Actor: actor, Kind: "config", Changes: d.Changes, Fingerprint: d.Fingerprint, Retests: []AgentChangeRun{}}
			if action == "agent.model_changed" {
				c.Kind = "model"
			}
			if c.Changes == nil {
				c.Changes = []string{}
			}
			for _, id := range d.RetestRuns {
				c.Retests = append(c.Retests, AgentChangeRun{RunID: id})
			}
			out = append(out, c)
			return nil
		}); err != nil {
			return err
		}
		for i := range out {
			for j := range out[i].Retests {
				x := &out[i].Retests[j]
				if err := tx.QueryRow(r.Context(), `SELECT scenario_id, status, verdict FROM runs WHERE id=$1`, x.RunID).Scan(&x.ScenarioID, &x.Status, &x.Verdict); err != nil && !errors.Is(err, pgx.ErrNoRows) {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}
