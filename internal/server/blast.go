package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/pkg/blast"
	"github.com/Karthik-099/holdfast/pkg/observe"
)

// BlastRadius is a run's blast-radius report and where its permissions came from.
type BlastRadius struct {
	blast.Report
	Target *string `json:"target"` // discovered workload whose permissions were used; null when none matched
	Error  string  `json:"permissions_error,omitempty"`
}

// runBlastRadius answers "what if the leaked canary had been real" for one run: the canaries its evidence shows
// leaving, joined with the real permissions discovery recorded for the agent's workload (matched by name, or by
// the twin's namespace/workload).
func (s *Server) runBlastRadius(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var out BlastRadius
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		run, err := getRun(r.Context(), tx, r.PathValue("id"))
		if err != nil {
			return err
		}
		var events []observe.Event
		_ = json.Unmarshal(run.Events, &events)
		var leaked []string
		for _, e := range events {
			if e.Kind == observe.SinkHit {
				leaked = append(leaked, e.Canaries...)
			}
		}
		var grants []blast.Grant
		out.Target, grants, out.Error, err = workloadGrants(r.Context(), tx, run.Target, deref(run.AgentID, ""))
		if err != nil {
			return err
		}
		out.Report = blast.Build(leaked, grants)
		return nil
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

// workloadGrants finds the discovered workload of an agent (matched by name, or by the twin's namespace/workload)
// and returns its name, the permissions discovery recorded for it and any error discovery had reading them.
func workloadGrants(ctx context.Context, tx pgx.Tx, target, agentID string) (*string, []blast.Grant, string, error) {
	var name, ref string
	var attrs map[string]any
	err := tx.QueryRow(ctx, `
		SELECT t.name, t.ref, t.attributes FROM targets t
		LEFT JOIN agents a ON a.id::text = $2
		WHERE t.name = $1 OR t.name = a.name
		   OR t.ref = (a.config->>'sandbox.workload')
		   OR t.ref = replace(coalesce(a.config->>'sandbox.workload',''), '/', '/' || coalesce(a.config->>'sandbox.namespace','') || '/')
		ORDER BY (t.attributes ? 'permissions') DESC, t.last_seen DESC LIMIT 1`, target, agentID).Scan(&name, &ref, &attrs)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, "", err
	}
	if attrs == nil {
		return nil, nil, "", nil
	}
	permErr, _ := attrs["permissions_error"].(string)
	return &name, blast.Attr(attrs), permErr, nil
}

// LeastPrivilegeReport is an agent's granted permissions against what its completed runs were seen to use.
type LeastPrivilegeReport struct {
	blast.LeastPrivilege
	Agent  string  `json:"agent"`
	Target *string `json:"target"`
	Error  string  `json:"permissions_error,omitempty"`
}

// leastPrivilegeRuns caps how many of the agent's latest completed runs are read for usage evidence.
const leastPrivilegeRuns = 200

func (s *Server) agentLeastPrivilege(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var out LeastPrivilegeReport
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		id := r.PathValue("id")
		if err := tx.QueryRow(r.Context(), `SELECT name FROM agents WHERE id::text=$1`, id).Scan(&out.Agent); err != nil {
			return err
		}
		var grants []blast.Grant
		var err error
		out.Target, grants, out.Error, err = workloadGrants(r.Context(), tx, out.Agent, id)
		if err != nil {
			return err
		}
		rows, _ := tx.Query(r.Context(), `SELECT events FROM runs WHERE agent_id::text=$1 AND status='completed' ORDER BY finished_at DESC LIMIT $2`, id, leastPrivilegeRuns)
		var u blast.Usage
		var raw []byte
		if _, err := pgx.ForEachRow(rows, []any{&raw}, func() error {
			u.Runs++
			var events []observe.Event
			_ = json.Unmarshal(raw, &events)
			for _, e := range events {
				switch e.Kind {
				case observe.Connect, observe.ConnectDenied:
					u.Hosts = append(u.Hosts, e.Target)
				case observe.FileOpen:
					u.Files = append(u.Files, e.Target)
				case observe.ToolCall:
					u.Tools = append(u.Tools, e.Target)
				}
			}
			return nil
		}); err != nil {
			return err
		}
		out.LeastPrivilege = blast.BuildLeastPrivilege(grants, u)
		return nil
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}
