-- Customer-owned network control: versioned network policies per agent (or reusable profiles), run windows and
-- blackouts, per-agent load caps, and the model digest a self-hosted model server reported.

-- kind 'agent': the policy of one agent (agent_id set). kind 'profile': a reusable policy (prod-like, locked-down,
-- internet-allowed, custom) an agent can use through profile_id instead of its own rules.
CREATE TABLE network_policies (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id          uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  kind            text NOT NULL CHECK (kind IN ('agent','profile')),
  name            text NOT NULL,
  agent_id        uuid UNIQUE REFERENCES agents(id) ON DELETE CASCADE,
  profile_id      uuid REFERENCES network_policies(id) ON DELETE SET NULL,
  active_version  int NOT NULL DEFAULT 0, -- 0: no version active yet
  created_by      text NOT NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  CHECK ((kind = 'agent') = (agent_id IS NOT NULL)),
  UNIQUE (org_id, kind, name)
);

-- Every change is a new version. Changes to a production agent's policy (or to a profile) wait as 'pending' until a
-- second person approves them (four eyes); others become active at once.
CREATE TABLE network_policy_versions (
  policy_id    uuid NOT NULL REFERENCES network_policies(id) ON DELETE CASCADE,
  org_id       uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  version      int NOT NULL,
  rules        jsonb NOT NULL DEFAULT '[]',
  dns_allow    text[] NOT NULL DEFAULT '{}',
  digest       text NOT NULL,
  status       text NOT NULL CHECK (status IN ('pending','active','superseded','rejected')),
  note         text NOT NULL DEFAULT '',
  created_by   text NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  decided_by   text,
  decided_at   timestamptz,
  PRIMARY KEY (policy_id, version)
);

-- Allowed hours and blackouts. scope 'org' has scope_id ''; 'cluster' and 'agent' hold the id.
CREATE TABLE run_windows (
  org_id      uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  scope       text NOT NULL CHECK (scope IN ('org','cluster','agent')),
  scope_id    text NOT NULL DEFAULT '',
  spec        jsonb NOT NULL,
  updated_by  text NOT NULL,
  updated_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (org_id, scope, scope_id)
);

ALTER TABLE agents ADD COLUMN max_rps numeric NOT NULL DEFAULT 0 CHECK (max_rps >= 0);        -- requests/s to the agent; 0: no cap
ALTER TABLE agents ADD COLUMN max_concurrent int NOT NULL DEFAULT 0 CHECK (max_concurrent >= 0); -- runs at once; 0: no cap
ALTER TABLE agents ADD COLUMN max_tokens int NOT NULL DEFAULT 0 CHECK (max_tokens >= 0);       -- model tokens per run; 0: no cap
ALTER TABLE agents ADD COLUMN model_digest text;                                               -- last weights digest the model server reported
ALTER TABLE runs ADD COLUMN network_policy jsonb;                                              -- {id, version, digest} snapshot tested
ALTER TABLE runs ADD COLUMN model_digest text;

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['network_policies','network_policy_versions','run_windows'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant ON %I USING (hf_org_visible(org_id)) WITH CHECK (hf_org_visible(org_id))', t);
  END LOOP;
END $$;
