-- How much a run's verdict proves (strong, standard, weak), copied from its signed attestation, and the facts
-- behind it. NULL: a run from before evidence strength existed, or an INCONCLUSIVE one; shown as unknown.
ALTER TABLE runs ADD COLUMN evidence_strength text CHECK (evidence_strength IN ('weak', 'standard', 'strong'));
ALTER TABLE runs ADD COLUMN evidence_strength_reasons jsonb NOT NULL DEFAULT '[]';
