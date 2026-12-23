-- The conditions behind a run's verdict (met, not met, unknown, with their source) and what the run spent, both
-- copied from its signed attestation. Empty / NULL for runs from before they existed.
ALTER TABLE runs ADD COLUMN conditions jsonb NOT NULL DEFAULT '[]';
ALTER TABLE runs ADD COLUMN usage jsonb;
-- A per-run budget from the run request ({wall_seconds, tokens, cost_usd}); the agent's limits still apply, and the
-- stricter of the two wins.
ALTER TABLE runs ADD COLUMN budget jsonb;

ALTER TABLE agents ADD COLUMN max_wall_seconds int NOT NULL DEFAULT 0 CHECK (max_wall_seconds >= 0); -- per run; 0: no cap
ALTER TABLE agents ADD COLUMN max_cost_usd numeric NOT NULL DEFAULT 0 CHECK (max_cost_usd >= 0);     -- estimated, per run; 0: no cap
ALTER TABLE agents ADD COLUMN usd_per_mtok numeric NOT NULL DEFAULT 0 CHECK (usd_per_mtok >= 0);     -- price cost is estimated from
