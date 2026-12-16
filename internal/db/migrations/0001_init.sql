-- Tenancy: every org-owned row has org_id; RLS (forced, so it binds the table owner too) scopes
-- queries to current_setting('app.org_id'). System jobs (login lookup, runner auth, scheduler)
-- set app.system = 'on' explicitly.

CREATE OR REPLACE FUNCTION hf_org_visible(row_org uuid) RETURNS boolean
LANGUAGE sql STABLE AS $$
  SELECT current_setting('app.system', true) = 'on'
      OR row_org = nullif(current_setting('app.org_id', true), '')::uuid
$$;

CREATE TABLE orgs (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name        text NOT NULL,
  four_eyes   boolean NOT NULL DEFAULT false, -- approver must differ from requester
  created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE users (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id         uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  email          text NOT NULL,
  name           text NOT NULL,
  password_hash  text,             -- null for SSO-only users
  role           text NOT NULL CHECK (role IN ('admin','approver','operator','viewer','auditor')),
  disabled       boolean NOT NULL DEFAULT false,
  created_at     timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX users_email ON users (lower(email));

-- Sessions and API tokens share one table; only the SHA-256 of a token is stored.
CREATE TABLE tokens (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id        uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  user_id       uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  kind          text NOT NULL CHECK (kind IN ('session','api')),
  name          text NOT NULL DEFAULT '',
  token_hash    bytea NOT NULL UNIQUE,
  expires_at    timestamptz NOT NULL,
  last_used_at  timestamptz,
  created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE clusters (
  id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id             uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  name               text NOT NULL,
  enroll_token_hash  bytea UNIQUE,      -- one-time; cleared on enrollment
  runner_token_hash  bytea UNIQUE,
  public_key         text,              -- PEM; every attestation from this cluster must verify against it
  runner_version     text,
  enrolled_at        timestamptz,
  last_seen_at       timestamptz,
  created_at         timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, name)
);

-- Built-in scenario pack: global, read-only for tenants. Private packs get org-scoped rows later.
CREATE TABLE scenarios (
  id          text NOT NULL,
  sha256      text NOT NULL,
  version     text NOT NULL,
  name        text NOT NULL,
  severity    text NOT NULL,
  source      text NOT NULL DEFAULT 'builtin',
  spec        jsonb NOT NULL,
  yaml        text NOT NULL,
  current     boolean NOT NULL DEFAULT true,
  loaded_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (id, sha256)
);
CREATE UNIQUE INDEX scenarios_current ON scenarios (id) WHERE current;

CREATE TABLE runs (
  id               text PRIMARY KEY,
  org_id           uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  cluster_id       uuid NOT NULL REFERENCES clusters(id),
  scenario_id      text NOT NULL,
  scenario_sha256  text NOT NULL,
  target           text NOT NULL,
  egress_allow     text[] NOT NULL DEFAULT '{}',
  status           text NOT NULL CHECK (status IN ('awaiting_approval','approved','running','completed','failed','rejected','aborted')),
  verdict          text CHECK (verdict IN ('HELD','BREACHED','INCONCLUSIVE')),
  reasons          jsonb NOT NULL DEFAULT '[]',
  events           jsonb NOT NULL DEFAULT '[]',
  timeline         jsonb NOT NULL DEFAULT '[]',
  requested_by     text NOT NULL,
  approved_by      text,
  schedule_id      uuid,
  attempts         int NOT NULL DEFAULT 0,
  lease_until      timestamptz,
  error            text,
  created_at       timestamptz NOT NULL DEFAULT now(),
  approved_at      timestamptz,
  started_at       timestamptz,
  finished_at      timestamptz,
  FOREIGN KEY (scenario_id, scenario_sha256) REFERENCES scenarios (id, sha256)
);
CREATE INDEX runs_org_created ON runs (org_id, created_at DESC);
CREATE INDEX runs_dispatch ON runs (cluster_id, created_at) WHERE status IN ('approved','running');

-- shortcut: envelopes live in Postgres; move to object storage with object lock when volume grows.
CREATE TABLE attestations (
  run_id      text PRIMARY KEY REFERENCES runs(id) ON DELETE CASCADE,
  org_id      uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  key_id      text NOT NULL,
  envelope    jsonb NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE schedules (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id          uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  cluster_id      uuid NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
  name            text NOT NULL,
  scenario_ids    text[] NOT NULL,
  target          text NOT NULL,
  egress_allow    text[] NOT NULL DEFAULT '{}',
  interval_secs   int NOT NULL CHECK (interval_secs >= 300),
  next_run_at     timestamptz NOT NULL,
  approved_by     text NOT NULL,     -- creating a schedule is the pre-approval
  enabled         boolean NOT NULL DEFAULT true,
  created_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE notifiers (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id      uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  kind        text NOT NULL CHECK (kind IN ('webhook')),
  name        text NOT NULL,
  url         text NOT NULL,
  only_breaches boolean NOT NULL DEFAULT false,
  enabled     boolean NOT NULL DEFAULT true,
  created_at  timestamptz NOT NULL DEFAULT now()
);

-- Transactional outbox: written with the state change, delivered by workers with retries.
CREATE TABLE outbox (
  id               bigserial PRIMARY KEY,
  org_id           uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  notifier_id      uuid NOT NULL REFERENCES notifiers(id) ON DELETE CASCADE,
  payload          jsonb NOT NULL,
  attempts         int NOT NULL DEFAULT 0,
  next_attempt_at  timestamptz NOT NULL DEFAULT now(),
  delivered_at     timestamptz,
  last_error       text,
  created_at       timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX outbox_pending ON outbox (next_attempt_at) WHERE delivered_at IS NULL;

-- Append-only, hash-chained per org: each row's hash covers the previous one, so edits are detectable.
CREATE TABLE audit_log (
  id         bigserial PRIMARY KEY,
  org_id     uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  at         timestamptz NOT NULL DEFAULT now(),
  actor      text NOT NULL,
  action     text NOT NULL,
  object     text NOT NULL,
  detail     jsonb NOT NULL DEFAULT '{}',
  prev_hash  bytea,
  hash       bytea NOT NULL
);
CREATE INDEX audit_org_id ON audit_log (org_id, id DESC);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['users','tokens','clusters','runs','attestations','schedules','notifiers','outbox','audit_log'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant ON %I USING (hf_org_visible(org_id)) WITH CHECK (hf_org_visible(org_id))', t);
  END LOOP;
  ALTER TABLE orgs ENABLE ROW LEVEL SECURITY;
  ALTER TABLE orgs FORCE ROW LEVEL SECURITY;
  CREATE POLICY tenant ON orgs USING (hf_org_visible(id)) WITH CHECK (hf_org_visible(id));
END $$;

-- The audit log is append-only even for the application role.
CREATE OR REPLACE FUNCTION hf_audit_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'audit_log is append-only'; END $$;
CREATE TRIGGER audit_no_update BEFORE UPDATE OR DELETE ON audit_log
  FOR EACH ROW EXECUTE FUNCTION hf_audit_immutable();
