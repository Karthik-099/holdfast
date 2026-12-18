-- Rate limits and the Slack replay cache, shared by every replica. Like scenarios and intel_items these are not
-- tenant data (keys are hashes of limiter name + IP/email/org), so they carry no org_id and no RLS; only the
-- application role, which owns them, can reach them.
CREATE TABLE rate_counters (
  key         bytea PRIMARY KEY,           -- sha256(limiter name, key)
  count       int NOT NULL,
  expires_at  timestamptz NOT NULL          -- end of the fixed window that started with the first hit
);
CREATE INDEX rate_counters_expiry ON rate_counters (expires_at);

CREATE TABLE slack_replays (
  sig_hash    bytea PRIMARY KEY,           -- sha256(connector id, signature)
  expires_at  timestamptz NOT NULL
);
CREATE INDEX slack_replays_expiry ON slack_replays (expires_at);
