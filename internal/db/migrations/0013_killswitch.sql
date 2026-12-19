-- Kill switch: scoped, levelled halts with four-eyes resume, break-glass tokens, WebAuthn step-up keys,
-- runner acknowledgements (drills measure them) and production containment of discovered agents.
CREATE TABLE halts (
  id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id               uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  scope_kind           text NOT NULL CHECK (scope_kind IN ('org','cluster','agent','scenario')),
  scope_id             text NOT NULL DEFAULT '', -- '' for org; cluster/agent uuid; scenario id
  scope_name           text NOT NULL DEFAULT '',
  level                int NOT NULL CHECK (level BETWEEN 1 AND 3),
  reason               text NOT NULL CHECK (length(btrim(reason)) > 0),
  via                  text NOT NULL,
  drill                boolean NOT NULL DEFAULT false, -- drills are delivered to runners but block nothing
  halted_by            text NOT NULL,
  halted_at            timestamptz NOT NULL DEFAULT now(),
  runs_aborted         int NOT NULL DEFAULT 0,
  resume_requested_by  text,
  resume_requested_at  timestamptz,
  resume_reason        text,
  resumed_at           timestamptz,
  resumed_by           text,
  resume_approved_by   text,
  report               jsonb
);
CREATE INDEX halts_active ON halts (org_id) WHERE resumed_at IS NULL;

CREATE TABLE halt_acks (
  halt_id     uuid NOT NULL REFERENCES halts(id) ON DELETE CASCADE,
  org_id      uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  cluster_id  uuid NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
  acked_at    timestamptz NOT NULL DEFAULT now(),
  detail      jsonb NOT NULL DEFAULT '{}',
  PRIMARY KEY (halt_id, cluster_id)
);

-- Offline break-glass tokens: single use, halt only; only the SHA-256 is stored.
CREATE TABLE breakglass_tokens (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id      uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  token_hash  bytea NOT NULL UNIQUE,
  label       text NOT NULL DEFAULT '',
  created_by  text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  used_at     timestamptz,
  used_from   text
);

CREATE TABLE webauthn_credentials (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id         uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  user_id        uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name           text NOT NULL,
  credential_id  bytea NOT NULL UNIQUE,
  public_key     bytea NOT NULL, -- SPKI DER
  alg            int NOT NULL CHECK (alg IN (-7, -257)),
  sign_count     bigint NOT NULL DEFAULT 0,
  created_at     timestamptz NOT NULL DEFAULT now(),
  last_used_at   timestamptz
);

-- One outstanding challenge per user and purpose; consumed on use.
CREATE TABLE webauthn_challenges (
  user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  org_id      uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  purpose     text NOT NULL CHECK (purpose IN ('register','assert')),
  challenge   bytea NOT NULL,
  expires_at  timestamptz NOT NULL,
  PRIMARY KEY (user_id, purpose)
);

CREATE TABLE containments (
  id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id                uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  target_id             uuid NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
  action                text NOT NULL CHECK (action IN ('scale_to_zero','deny_all_netpol','disable_keys')),
  params                jsonb NOT NULL DEFAULT '{}',
  reason                text NOT NULL CHECK (length(btrim(reason)) > 0),
  status                text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','contained','failed','restore_requested','restoring','restored')),
  requested_by          text NOT NULL,
  created_at            timestamptz NOT NULL DEFAULT now(),
  previous_state        jsonb,
  error                 text,
  signature             text,
  restore_requested_by  text,
  restore_approved_by   text,
  restored_at           timestamptz
);

ALTER TABLE orgs ADD COLUMN auto_halt_on text[] NOT NULL DEFAULT '{}';
ALTER TABLE orgs ADD COLUMN auto_halt_level int NOT NULL DEFAULT 1 CHECK (auto_halt_level BETWEEN 1 AND 3);

-- containment tasks (kind contain | restore) run on the runner like tests and discoveries; kinds are set only by
-- server code, so the column check goes rather than every feature rewriting it
ALTER TABLE integration_tasks DROP CONSTRAINT IF EXISTS integration_tasks_kind_check;
ALTER TABLE integration_tasks ADD COLUMN containment_id uuid REFERENCES containments(id) ON DELETE CASCADE;

-- hf_halted: is work on (cluster, agent, scenarios) covered by an active, non-drill halt of org? Runs with the
-- caller's rights, so row-level security still applies.
CREATE OR REPLACE FUNCTION hf_halted(o uuid, c text, a text, sc text[]) RETURNS boolean
LANGUAGE sql STABLE AS $$
  SELECT EXISTS (SELECT 1 FROM halts h WHERE h.org_id = o AND h.resumed_at IS NULL AND NOT h.drill AND (
    h.scope_kind = 'org' OR (h.scope_kind = 'cluster' AND h.scope_id = c) OR (h.scope_kind = 'agent' AND h.scope_id = a)
    OR (h.scope_kind = 'scenario' AND h.scope_id = ANY(sc))))
$$;

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['halts','halt_acks','breakglass_tokens','webauthn_credentials','webauthn_challenges','containments'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant ON %I USING (hf_org_visible(org_id)) WITH CHECK (hf_org_visible(org_id))', t);
  END LOOP;
END $$;
