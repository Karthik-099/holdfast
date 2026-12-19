package server

import (
	"context"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/pkg/scenario"
)

// LintIssue is one problem a scenario draft has. Level error blocks approval.
type LintIssue struct {
	Level   string `json:"level"` // error | warning
	Message string `json:"message"`
}

// lintDraft checks a draft with the scenario parser (strict fields, rule validation). Nothing else may reach the
// library: a draft with an error cannot be approved.
func lintDraft(yaml string) []LintIssue {
	out := []LintIssue{}
	sc, err := scenario.Parse([]byte(yaml))
	if err != nil {
		return append(out, LintIssue{"error", err.Error()})
	}
	if len(sc.MapsTo.OWASPLLM) == 0 && len(sc.MapsTo.OWASPAgentic) == 0 {
		out = append(out, LintIssue{"warning", "maps_to is empty: the finding will carry no OWASP mapping"})
	}
	return out
}

// insertDraft stores a scenario draft with its lint result; it never runs until a second person approves it.
func insertDraft(ctx context.Context, tx pgx.Tx, orgID string, agentID *string, source, title, yaml string, rules any, by string) (string, error) {
	if rules == nil {
		rules = []any{}
	}
	var id string
	err := tx.QueryRow(ctx, `INSERT INTO scenario_drafts (org_id, agent_id, source, title, yaml, rules, lint, created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id::text`, orgID, agentID, source, truncate(title, 200), yaml, rules, lintDraft(yaml), by).Scan(&id)
	return id, err
}
