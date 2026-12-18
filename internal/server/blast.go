package server

import (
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
		var name, ref string
		var attrs map[string]any
		err = tx.QueryRow(r.Context(), `
			SELECT t.name, t.ref, t.attributes FROM targets t
			LEFT JOIN agents a ON a.id::text = $2
			WHERE t.name = $1 OR t.name = a.name
			   OR t.ref = (a.config->>'sandbox.workload')
			   OR t.ref = replace(coalesce(a.config->>'sandbox.workload',''), '/', '/' || coalesce(a.config->>'sandbox.namespace','') || '/')
			ORDER BY (t.attributes ? 'permissions') DESC, t.last_seen DESC LIMIT 1`, run.Target, deref(run.AgentID, "")).Scan(&name, &ref, &attrs)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		var grants []blast.Grant
		if attrs != nil {
			out.Target = &name
			grants = blast.Attr(attrs)
			out.Error, _ = attrs["permissions_error"].(string)
		}
		out.Report = blast.Build(leaked, grants)
		return nil
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}
