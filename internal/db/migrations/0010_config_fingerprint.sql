-- Model-upgrade regression gate: the fingerprint is SHA-256 over the canonical JSON of an agent's behaviour-relevant,
-- non-secret configuration. Runs record the fingerprint (and that configuration) they actually tested, stamped at
-- lease, so the gate can demand a fresh pass after the agent changes.
ALTER TABLE agents ADD COLUMN config_fingerprint text;
ALTER TABLE agents ADD COLUMN config_changed_at timestamptz; -- last time the fingerprint changed; NULL = never
ALTER TABLE runs ADD COLUMN config_fingerprint text;
ALTER TABLE runs ADD COLUMN agent_config jsonb;
