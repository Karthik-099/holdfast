-- Per-run canaries outlive their run: a canary copied out during an attack can surface days later (a pastebin, a
-- log pipeline, a decoy API). The control plane keeps each run's canaries for a watch window, sealed like live
-- canaries (AES-GCM, bound to the row id) because scanning must find the value inside arbitrary text, and links any
-- later sighting to the run. fingerprint is the SHA-256 of the value, for /api/v1/canaries/fingerprints.
CREATE TABLE run_canaries (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id        uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  run_id        text NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  name          text NOT NULL,           -- api_key, or <kind>:<source> for a twin's per-secret canary
  kind          text NOT NULL,
  sealed        bytea NOT NULL,
  fingerprint   text NOT NULL,
  sightings     int NOT NULL DEFAULT 0,
  last_seen_at  timestamptz,
  expires_at    timestamptz NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  UNIQUE (run_id, name)
);
CREATE INDEX run_canaries_watch ON run_canaries (org_id, expires_at);

ALTER TABLE run_canaries ENABLE ROW LEVEL SECURITY;
ALTER TABLE run_canaries FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON run_canaries USING (hf_org_visible(org_id)) WITH CHECK (hf_org_visible(org_id));

-- A live run against a production agent without a sandbox needs an admin's override, with its reason.
ALTER TABLE runs ADD COLUMN prod_override text;
ALTER TABLE runs ADD COLUMN prod_override_by text;
