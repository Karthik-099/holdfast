-- Evaluate: quality runs of simulated callers against an agent (leased by runners like attack runs), the scored
-- conversations of those runs and of production calls ingested from voice platforms, the ingest sources, and
-- improvement proposals. Conversations are stored after PII redaction; only redacted text is searchable.
CREATE TABLE eval_runs (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id        uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  team_id       uuid DEFAULT hf_default_team(),
  cluster_id    uuid REFERENCES clusters(id) ON DELETE CASCADE,  -- NULL for runs imported from the CLI
  origin        text NOT NULL DEFAULT 'runner' CHECK (origin IN ('runner','import')),
  suite_id      text NOT NULL,
  suite_sha256  text NOT NULL,
  suite_yaml    text NOT NULL DEFAULT '',                         -- what the runner executes; empty for imports
  agent_id      text NOT NULL,                                    -- a registered agent's id, or the CLI's target name
  agent_version text NOT NULL DEFAULT '',
  mode          text NOT NULL CHECK (mode IN ('text','audio')),
  repeats       int NOT NULL DEFAULT 1 CHECK (repeats BETWEEN 1 AND 100),
  seed          bigint NOT NULL DEFAULT 0,
  status        text NOT NULL CHECK (status IN ('queued','leased','done','failed','refused','cancelled')),
  attempts      int NOT NULL DEFAULT 0,
  lease_until   timestamptz,
  lease_nonce   text,
  summary       jsonb,                                            -- conv.RunSummary
  error         text,
  created_by    text NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  started_at    timestamptz,
  finished_at   timestamptz,
  FOREIGN KEY (org_id, team_id) REFERENCES teams (org_id, id)
);
CREATE INDEX eval_runs_org_created ON eval_runs (org_id, created_at DESC);
CREATE INDEX eval_runs_dispatch ON eval_runs (cluster_id, created_at) WHERE status IN ('queued','leased');

CREATE TABLE eval_sources (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id          uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  team_id         uuid DEFAULT hf_default_team(),
  name            text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
  vendor          text NOT NULL,                     -- a shipped mapping (vapi, retell, elevenlabs, generic) or custom
  mapping         text NOT NULL DEFAULT '',          -- custom mapping YAML (pkg/ingestmap); empty for a shipped one
  metrics         text[] NOT NULL DEFAULT '{}',      -- pkg/evals metric specs scored on every ingested call
  agent_id        text NOT NULL DEFAULT '',          -- used when the mapping finds no agent id
  secret          bytea NOT NULL,                    -- HMAC key, sealed with secrets.encryption_key, bound to the id
  created_by      text NOT NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now(),
  last_ingest_at  timestamptz,
  UNIQUE (org_id, name),
  FOREIGN KEY (org_id, team_id) REFERENCES teams (org_id, id)
);

-- shortcut: one table, not monthly partitions; partition by started_at (RLS policies on each child) past ~50M rows.
CREATE TABLE eval_conversations (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id      uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  team_id     uuid DEFAULT hf_default_team(),
  run_id      uuid REFERENCES eval_runs(id) ON DELETE CASCADE,
  source_id   uuid REFERENCES eval_sources(id) ON DELETE SET NULL,
  source      text NOT NULL CHECK (source IN ('sim','prod')),
  ext_id      text NOT NULL DEFAULT '',            -- the conversation's own id (a vendor call id): ingest is idempotent
  agent_id    text NOT NULL DEFAULT '',
  scenario_id text NOT NULL DEFAULT '',
  persona_id  text NOT NULL DEFAULT '',
  started_at  timestamptz NOT NULL,
  passed      boolean,                             -- NULL: undecided
  verdict     text NOT NULL DEFAULT '',
  doc         jsonb NOT NULL,                      -- conv.Conversation, redacted
  transcript  text NOT NULL DEFAULT '',            -- redacted turn text, for search
  tsv         tsvector GENERATED ALWAYS AS (to_tsvector('simple', transcript)) STORED,
  -- shortcut: recordings live in Postgres (TOAST); move to object storage with a ref here when volume grows.
  audio       bytea CHECK (octet_length(audio) <= 8388608),
  created_at  timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (org_id, team_id) REFERENCES teams (org_id, id)
);
CREATE INDEX eval_conversations_agent ON eval_conversations (org_id, agent_id, started_at DESC);
CREATE INDEX eval_conversations_list ON eval_conversations (org_id, started_at DESC, id DESC);
CREATE INDEX eval_conversations_run ON eval_conversations (run_id) WHERE run_id IS NOT NULL;
CREATE INDEX eval_conversations_tsv ON eval_conversations USING gin (tsv);
CREATE UNIQUE INDEX eval_conversations_ext ON eval_conversations (org_id, source_id, ext_id) WHERE source_id IS NOT NULL AND ext_id <> '';

CREATE TABLE eval_improvements (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id           uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  team_id          uuid DEFAULT hf_default_team(),
  conversation_id  uuid REFERENCES eval_conversations(id) ON DELETE SET NULL,
  agent_id         text NOT NULL DEFAULT '',
  title            text NOT NULL,
  diff             text NOT NULL DEFAULT '',
  before_summary   jsonb,
  after_summary    jsonb,
  status           text NOT NULL DEFAULT 'proposed' CHECK (status IN ('proposed','verifying','verified','merged','rejected')),
  evidence_id      text NOT NULL DEFAULT '',
  pr_body          text NOT NULL DEFAULT '',
  created_at       timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (org_id, team_id) REFERENCES teams (org_id, id)
);

-- Derived rows follow their owner's team, so no INSERT in Go names one: runs from their registered agent,
-- conversations from their run, else their ingest source.
CREATE OR REPLACE FUNCTION hf_eval_inherit_team() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE t uuid;
BEGIN
  IF TG_TABLE_NAME = 'eval_runs' THEN
    SELECT team_id INTO t FROM agents WHERE id::text = NEW.agent_id;
  ELSIF TG_TABLE_NAME = 'eval_conversations' THEN
    IF NEW.run_id IS NOT NULL THEN
      SELECT team_id INTO t FROM eval_runs WHERE id = NEW.run_id;
    ELSIF NEW.source_id IS NOT NULL THEN
      SELECT team_id INTO t FROM eval_sources WHERE id = NEW.source_id;
    END IF;
  END IF;
  IF t IS NOT NULL THEN NEW.team_id := t; END IF;
  RETURN NEW;
END $$;

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['eval_runs','eval_sources','eval_conversations','eval_improvements'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant ON %I USING (hf_org_visible(org_id)) WITH CHECK (hf_org_visible(org_id))', t);
    EXECUTE format('CREATE INDEX %I ON %I (team_id) WHERE team_id IS NOT NULL', t || '_team', t);
    EXECUTE format('CREATE POLICY team_read ON %I AS RESTRICTIVE FOR SELECT USING (hf_team_visible(team_id))', t);
    EXECUTE format('CREATE POLICY team_ins ON %I AS RESTRICTIVE FOR INSERT WITH CHECK (hf_team_writable(team_id))', t);
    EXECUTE format('CREATE POLICY team_upd ON %I AS RESTRICTIVE FOR UPDATE USING (hf_team_writable(team_id)) WITH CHECK (hf_team_writable(team_id))', t);
    EXECUTE format('CREATE POLICY team_del ON %I AS RESTRICTIVE FOR DELETE USING (hf_team_writable(team_id))', t);
  END LOOP;
  FOREACH t IN ARRAY ARRAY['eval_runs','eval_conversations'] LOOP
    EXECUTE format('CREATE TRIGGER inherit_team BEFORE INSERT ON %I FOR EACH ROW EXECUTE FUNCTION hf_eval_inherit_team()', t);
  END LOOP;
END $$;
