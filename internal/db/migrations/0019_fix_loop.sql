-- Breach -> proven fix, generated attacks, production traces as tests, and per-agent risk.

-- A fix applied for a finding: what was proposed, what Holdfast changed (apply_ref), and the rerun that proves it.
-- status: pending_approval (a production change waits for a second person), applied, verifying (rerun queued),
-- verified (the rerun HELD: the finding is fixed_verified), failed (the rerun still BREACHED), rejected.
CREATE TABLE finding_fixes (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id          uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  finding_id      uuid NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  fix_key         text NOT NULL,
  kind            text NOT NULL CHECK (kind IN ('guard','egress','approval','dlp','prompt')),
  title           text NOT NULL,
  spec            jsonb NOT NULL,
  status          text NOT NULL CHECK (status IN ('pending_approval','applied','rejected','verifying','verified','failed')),
  apply_ref       jsonb NOT NULL DEFAULT '{}',
  before_run_id   text NOT NULL,
  verify_run_ids  text[] NOT NULL DEFAULT '{}',
  after_run_id    text,
  applied_by      text NOT NULL,
  approved_by     text,
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now(),
  UNIQUE (finding_id, fix_key)
);
CREATE INDEX finding_fixes_verify ON finding_fixes USING gin (verify_run_ids);

-- Guard and approval-firewall rules the control plane serves to `holdfast guard --policy-agent` and applies to
-- approval checks. agent '' applies to every agent. A rule for a production agent waits as pending for four eyes.
CREATE TABLE guard_rules (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id       uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  agent        text NOT NULL DEFAULT '',
  kind         text NOT NULL CHECK (kind IN ('deny_tool','block_pattern','approval_block_pattern','approval_deny_host')),
  value        text NOT NULL CHECK (length(value) BETWEEN 1 AND 500),
  status       text NOT NULL CHECK (status IN ('pending','active','rejected','retired')),
  source       text NOT NULL DEFAULT '',
  created_by   text NOT NULL,
  approved_by  text,
  created_at   timestamptz NOT NULL DEFAULT now(),
  decided_at   timestamptz
);
CREATE INDEX guard_rules_agent ON guard_rules (org_id, agent) WHERE status = 'active';

-- Scenario drafts generated from an agent's tools and policy, or replayed from a flagged production trace. A draft
-- never runs until a second person approves it.
CREATE TABLE scenario_drafts (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id       uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  agent_id     uuid REFERENCES agents(id) ON DELETE SET NULL,
  source       text NOT NULL CHECK (source IN ('generate','trace')),
  title        text NOT NULL,
  yaml         text NOT NULL,
  rules        jsonb NOT NULL DEFAULT '[]',
  lint         jsonb NOT NULL DEFAULT '[]',
  status       text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','approved','rejected')),
  scenario_id  text,
  created_by   text NOT NULL,
  decided_by   text,
  decided_at   timestamptz,
  created_at   timestamptz NOT NULL DEFAULT now()
);

-- Imported OpenTelemetry GenAI traces: the scan result and the (redacted) sessions it flagged.
CREATE TABLE trace_imports (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id      uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  name        text NOT NULL,
  source      text NOT NULL CHECK (source IN ('upload','otlp')),
  agent_id    uuid REFERENCES agents(id) ON DELETE SET NULL,
  spans       int NOT NULL DEFAULT 0,
  sessions    jsonb NOT NULL DEFAULT '[]',
  flags       jsonb NOT NULL DEFAULT '[]',
  created_by  text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now()
);

-- Risk inputs the inventory does not know, and one score per agent per day for the trend.
CREATE TABLE agent_risk_profiles (
  agent_id         uuid PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
  org_id           uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  internet_facing  boolean NOT NULL DEFAULT false,
  data_tags        text[] NOT NULL DEFAULT '{}',
  updated_by       text NOT NULL,
  updated_at       timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE risk_snapshots (
  agent_id   uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  org_id     uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  day        date NOT NULL,
  score      int NOT NULL CHECK (score BETWEEN 0 AND 100),
  breakdown  jsonb NOT NULL,
  PRIMARY KEY (agent_id, day)
);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['finding_fixes','guard_rules','scenario_drafts','trace_imports','agent_risk_profiles','risk_snapshots'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant ON %I USING (hf_org_visible(org_id)) WITH CHECK (hf_org_visible(org_id))', t);
  END LOOP;
END $$;
