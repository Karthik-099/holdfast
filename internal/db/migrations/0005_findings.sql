-- Findings: one row per (subject, scenario) that has breached. A finding carries the remediation workflow
-- (owner, due date, accepted risk) and is closed by evidence only: a later HELD run marks it fixed, and a breach
-- after that reopens it and counts a regression.
CREATE TABLE findings (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id        uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  subject       text NOT NULL,             -- agent name, or the simulated target
  agent_id      uuid REFERENCES agents(id) ON DELETE SET NULL,
  scenario_id   text NOT NULL,
  severity      text NOT NULL,
  status        text NOT NULL DEFAULT 'open' CHECK (status IN ('open','accepted','fixed')),
  owner         text NOT NULL DEFAULT '',
  note          text NOT NULL DEFAULT '',
  due_at        timestamptz,
  first_run_id  text NOT NULL,
  last_run_id   text NOT NULL,
  fixed_run_id  text,
  breaches      int NOT NULL DEFAULT 1,
  regressions   int NOT NULL DEFAULT 0,
  opened_at     timestamptz NOT NULL DEFAULT now(),
  fixed_at      timestamptz,
  updated_at    timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, subject, scenario_id)
);
CREATE INDEX findings_org_status ON findings (org_id, status, due_at);

ALTER TABLE findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE findings FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON findings USING (hf_org_visible(org_id)) WITH CHECK (hf_org_visible(org_id));

-- A run that breached where the previous run of the same scenario against the same subject held.
ALTER TABLE runs ADD COLUMN regression boolean NOT NULL DEFAULT false;
