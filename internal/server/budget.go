package server

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/pkg/evidence"
)

// runBudget is a leased live run's budget: the agent's limits and the run request's budget, the stricter of each
// cap. nil when neither sets one (no budget: the run is bounded by its scenario timeouts only).
func runBudget(ctx context.Context, tx pgx.Tx, agentID, runID string) (*evidence.Budget, error) {
	var a evidence.Budget
	var raw []byte
	if err := tx.QueryRow(ctx, `SELECT a.max_wall_seconds, a.max_tokens, a.max_cost_usd::float8, a.usd_per_mtok::float8, r.budget
		FROM agents a, runs r WHERE a.id::text=$1 AND r.id=$2`, agentID, runID).Scan(&a.WallSeconds, &a.Tokens, &a.CostUSD, &a.USDPerMTok, &raw); err != nil {
		return nil, err
	}
	var r evidence.Budget
	if raw != nil {
		if err := json.Unmarshal(raw, &r); err != nil {
			return nil, err
		}
	}
	b := evidence.Budget{WallSeconds: stricter(a.WallSeconds, r.WallSeconds), Tokens: stricter(a.Tokens, r.Tokens),
		CostUSD: stricter(a.CostUSD, r.CostUSD), USDPerMTok: a.USDPerMTok} // the price is the agent's, set by an admin
	if b.USDPerMTok == 0 {
		b.USDPerMTok = r.USDPerMTok
	}
	if b.WallSeconds == 0 && b.Tokens == 0 && b.CostUSD == 0 {
		return nil, nil
	}
	return &b, nil
}

// stricter is the smaller of two caps where 0 is no cap.
func stricter[T int | float64](a, b T) T {
	if a == 0 || (b != 0 && b < a) {
		return b
	}
	return a
}
