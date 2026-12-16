package server

import (
	"net/http"
	"sort"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/pkg/integration"
)

// AttackPath is one discovered target scored against the three legs of an agent attack path.
type AttackPath struct {
	TargetID    string              `json:"target_id"`
	Name        string              `json:"name"`
	Provider    string              `json:"provider"`
	Kind        string              `json:"kind"`
	Integration string              `json:"integration"`
	Legs        map[string][]string `json:"legs"`
	Complete    bool                `json:"complete"` // all three legs: one injection away from exfiltration
	AgentID     *string             `json:"agent_id"` // a registered agent with the same name, to prove it with a live run
	Verdict     *string             `json:"verdict"`  // latest verdict of runs against this target or agent
}

func (s *Server) listAttackPaths(w http.ResponseWriter, r *http.Request, p *Principal) error {
	rules := s.rules.Load()
	type row struct {
		ID, Name, Provider, Kind, Integration string
		Signals                               []string
		Rules                                 []string
		Tools                                 []string
		AgentID, Verdict                      *string
	}
	var rows []row
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		q, _ := tx.Query(r.Context(), `
			SELECT t.id::text, t.name, t.provider, t.kind, i.name, t.signals,
			       coalesce((SELECT array_agg(f->>'rule') FROM jsonb_array_elements(t.findings) f), '{}'),
			       coalesce((SELECT array_agg(x->>'name') FROM jsonb_array_elements(CASE WHEN jsonb_typeof(t.attributes->'tools')='array' THEN t.attributes->'tools' ELSE '[]' END) x), '{}'),
			       a.id::text,
			       (SELECT verdict FROM runs WHERE status='completed' AND (target=t.name OR (a.id IS NOT NULL AND agent_id=a.id)) ORDER BY finished_at DESC LIMIT 1)
			FROM targets t JOIN integrations i ON i.id = t.integration_id
			LEFT JOIN agents a ON a.name = t.name
			LIMIT 5000`)
		var err error
		rows, err = pgx.CollectRows(q, pgx.RowToStructByPos[row])
		return err
	})
	if err != nil {
		return err
	}
	out := make([]AttackPath, 0, len(rows))
	for i := range rows {
		x := &rows[i]
		legs := rules.AttackPath(integration.PathFacts{Kind: x.Kind, Signals: x.Signals, Findings: x.Rules, Tools: x.Tools})
		if len(legs) < 2 {
			continue // one capability alone is not a path
		}
		out = append(out, AttackPath{TargetID: x.ID, Name: x.Name, Provider: x.Provider, Kind: x.Kind, Integration: x.Integration,
			Legs: legs, Complete: len(legs) == 3, AgentID: x.AgentID, Verdict: x.Verdict})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Complete != out[j].Complete {
			return out[i].Complete
		}
		return out[i].Name < out[j].Name
	})
	return writeJSON(w, http.StatusOK, out)
}
