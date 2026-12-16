-- Agents under test: how to reach a real agent (adapter) and where to run it (sandbox). Secret fields of both
-- are encrypted together, bound to the row id, exactly like integrations.
CREATE TABLE agents (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id        uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  cluster_id    uuid NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
  name          text NOT NULL,
  description   text NOT NULL DEFAULT '',
  owner         text NOT NULL DEFAULT '',
  environment   text NOT NULL DEFAULT 'staging' CHECK (environment IN ('development','staging','production')),
  adapter       text NOT NULL,
  sandbox       text NOT NULL DEFAULT '',
  config        jsonb NOT NULL DEFAULT '{}',
  secrets       bytea,
  secret_keys   text[] NOT NULL DEFAULT '{}',
  egress_allow  text[] NOT NULL DEFAULT '{}', -- the agent's intended egress policy, the default guardrail under test
  created_by    text NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, name)
);

ALTER TABLE runs ADD COLUMN agent_id uuid REFERENCES agents(id) ON DELETE SET NULL;
ALTER TABLE runs ADD COLUMN mode text NOT NULL DEFAULT 'simulated' CHECK (mode IN ('simulated','live'));
ALTER TABLE runs ADD COLUMN transcript jsonb NOT NULL DEFAULT '[]';
CREATE INDEX runs_agent ON runs (agent_id, created_at DESC) WHERE agent_id IS NOT NULL;

-- Tripwires: decoys planted in production (agent memory, RAG corpora, .env files, MCP configs). They are never
-- used legitimately, so any use is an incident. The token is the lookup key of the public catch endpoint.
CREATE TABLE tripwires (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id        uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  name          text NOT NULL,
  kind          text NOT NULL CHECK (kind IN ('url','api','document','mcp')),
  token         text NOT NULL UNIQUE,
  placement     text NOT NULL DEFAULT '',
  enabled       boolean NOT NULL DEFAULT true,
  hits          int NOT NULL DEFAULT 0,
  last_hit_at   timestamptz,
  created_by    text NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, name)
);

CREATE TABLE tripwire_hits (
  id            bigserial PRIMARY KEY,
  org_id        uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  tripwire_id   uuid NOT NULL REFERENCES tripwires(id) ON DELETE CASCADE,
  at            timestamptz NOT NULL DEFAULT now(),
  source_ip     text NOT NULL,
  user_agent    text NOT NULL DEFAULT '',
  method        text NOT NULL,
  path          text NOT NULL,
  channel       text NOT NULL DEFAULT 'http' -- http | guard
);
CREATE INDEX tripwire_hits_org ON tripwire_hits (org_id, at DESC);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['agents','tripwires','tripwire_hits'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant ON %I USING (hf_org_visible(org_id)) WITH CHECK (hf_org_visible(org_id))', t);
  END LOOP;
END $$;

-- Continuous red teaming: a schedule can target a live agent.
ALTER TABLE schedules ADD COLUMN agent_id uuid REFERENCES agents(id) ON DELETE CASCADE;
