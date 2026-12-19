-- Canary placements: a live canary written into a real secret store (Vault, AWS Secrets Manager, a Kubernetes
-- Secret, ...) by a runner that holds the store's credentials. The control plane never sees those credentials:
-- it queues an operation (op) on the placement and the cluster's runner leases and performs it.
--
-- Live canaries gain the full typed kind registry (pkg/canary), expiry and rotation. A rotation keeps the old
-- value (prev_sealed) for a grace window so a leak of the old version still alerts, marked old_version.

ALTER TABLE live_canaries DROP CONSTRAINT IF EXISTS live_canaries_kind_check; -- kinds are validated in Go (pkg/canary)
ALTER TABLE live_canaries
  ADD COLUMN needle_sealed     bytea,               -- the watched fragment of a structured value (a key file line)
  ADD COLUMN fields_sealed     bytea,               -- JSON fields of a store-minted credential (aws_iam)
  ADD COLUMN version           int NOT NULL DEFAULT 1,
  ADD COLUMN rotate_every_secs int CHECK (rotate_every_secs IS NULL OR rotate_every_secs >= 3600),
  ADD COLUMN next_rotate_at    timestamptz,
  ADD COLUMN rotated_at        timestamptz,
  ADD COLUMN expires_at        timestamptz,
  ADD COLUMN prev_sealed       bytea,
  ADD COLUMN prev_needle_sealed bytea,
  ADD COLUMN prev_until        timestamptz,
  ADD COLUMN deleted_at        timestamptz;         -- revoking: hidden, kept until every planted copy is removed

ALTER TABLE canary_sightings ADD COLUMN old_version boolean NOT NULL DEFAULT false;

CREATE TABLE canary_placements (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id           uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  -- NULL once the canary is deleted: the placement stays until its runner has removed the planted copy
  canary_id        uuid REFERENCES live_canaries(id) ON DELETE SET NULL,
  canary_name      text NOT NULL,
  kind             text NOT NULL,
  cluster_id       uuid REFERENCES clusters(id) ON DELETE CASCADE, -- NULL for store 'beacon' (nothing to write)
  store            text NOT NULL,
  path             text NOT NULL,
  version          text NOT NULL DEFAULT '',  -- the store's own version id
  canary_version   int NOT NULL DEFAULT 0,    -- live_canaries.version last written
  want_version     int NOT NULL DEFAULT 0,    -- the version handed to the runner with the current lease
  state            text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','planted','failed','revoking')),
  op               text CHECK (op IN ('plant','rotate','revoke','verify')), -- queued work; NULL when idle
  lease_until      timestamptz,
  attempts         int NOT NULL DEFAULT 0,
  -- fire-on-use token (POST /api/v1/beacons/{token}): looked up by hash, sealed so a rotation can resend it
  beacon_hash      bytea UNIQUE,
  beacon_sealed    bytea,
  planted_at       timestamptz,
  last_verified_at timestamptz,
  error            text,
  created_by       text NOT NULL,
  created_at       timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, store, path)
);
CREATE INDEX canary_placements_canary ON canary_placements (canary_id);
CREATE INDEX canary_placements_dispatch ON canary_placements (cluster_id, created_at) WHERE op IS NOT NULL;

ALTER TABLE canary_placements ENABLE ROW LEVEL SECURITY;
ALTER TABLE canary_placements FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON canary_placements USING (hf_org_visible(org_id)) WITH CHECK (hf_org_visible(org_id));
