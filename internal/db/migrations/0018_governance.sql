-- Governance: policy as code, change management, risk exceptions, retention and legal hold, signed runner jobs.
SELECT set_config('app.system', 'on', true); -- backfills below cross orgs

-- Org-level policies. Every active version of every policy whose mode is not 'off' is evaluated where runs are
-- requested, approved, scheduled and leased. A version stays 'pending' until a second admin approves it when
-- governance.policy_four_eyes is on.
CREATE TABLE policies (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id         uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  name           text NOT NULL,
  description    text NOT NULL DEFAULT '',
  mode           text NOT NULL DEFAULT 'enforce' CHECK (mode IN ('off','warn','enforce')),
  active_version int,
  created_by     text NOT NULL,
  created_at     timestamptz NOT NULL DEFAULT now(),
  updated_at     timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, name)
);

CREATE TABLE policy_versions (
  org_id       uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  policy_id    uuid NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
  version      int NOT NULL,
  source       text NOT NULL,
  sha256       text NOT NULL,
  comment      text NOT NULL DEFAULT '',
  status       text NOT NULL CHECK (status IN ('pending','active','superseded','rejected')),
  proposed_by  text NOT NULL,
  proposed_at  timestamptz NOT NULL DEFAULT now(),
  decided_by   text,
  decided_at   timestamptz,
  PRIMARY KEY (policy_id, version)
);

-- Org governance settings (change management, exceptions, policy four-eyes) and retention settings.
ALTER TABLE orgs ADD COLUMN governance jsonb NOT NULL DEFAULT '{}';
ALTER TABLE orgs ADD COLUMN retention jsonb NOT NULL DEFAULT '{}';

-- Change management and multi-approval on runs.
ALTER TABLE runs ADD COLUMN change_ref text;
ALTER TABLE runs ADD COLUMN required_approvals int NOT NULL DEFAULT 1 CHECK (required_approvals BETWEEN 1 AND 10);
ALTER TABLE runs ADD COLUMN policy_decision jsonb;          -- last evaluation: {decision, rules, versions}
ALTER TABLE runs ADD COLUMN legal_hold boolean NOT NULL DEFAULT false;
ALTER TABLE runs ADD COLUMN redacted_at timestamptz;        -- transcript display copy redacted (evidence keeps the original hash)
ALTER TABLE runs ADD COLUMN purged jsonb NOT NULL DEFAULT '[]'; -- what retention removed: transcript, events, timeline
ALTER TABLE schedules ADD COLUMN change_ref text;

-- Every approval of a run, so a policy can ask for several and a signed job can name them all.
CREATE TABLE run_approvals (
  run_id      text NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  org_id      uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  approver    text NOT NULL,
  via         text NOT NULL DEFAULT 'console',
  approved_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (run_id, approver)
);
INSERT INTO run_approvals (run_id, org_id, approver, approved_at)
  SELECT id, org_id, approved_by, coalesce(approved_at, created_at) FROM runs
  WHERE approved_by IS NOT NULL AND status <> 'rejected' AND approved_by NOT LIKE 'schedule:%';

-- Risk exceptions: an accepted finding carries a justification and an expiry; self-acceptance waits for a second approver.
ALTER TABLE findings ADD COLUMN justification text;
ALTER TABLE findings ADD COLUMN accepted_until timestamptz;
ALTER TABLE findings ADD COLUMN accepted_by text;
ALTER TABLE findings ADD COLUMN acceptance_request jsonb;   -- {by, justification, until, at} awaiting a second approver
ALTER TABLE findings ADD COLUMN legal_hold boolean NOT NULL DEFAULT false;
UPDATE findings SET accepted_until = now() + interval '30 days', justification = 'legacy', accepted_by = 'legacy'
  WHERE status = 'accepted' AND accepted_until IS NULL;
CREATE INDEX findings_accept_expiry ON findings (accepted_until) WHERE status = 'accepted';

-- Signed jobs: new enrolments verify job signatures; runners enrolled before this keep warning until re-enrolled.
ALTER TABLE clusters ADD COLUMN require_signed_jobs boolean NOT NULL DEFAULT true;
UPDATE clusters SET require_signed_jobs = false WHERE enrolled_at IS NOT NULL;

-- Connectors that validate change references (servicenow, change_webhook), plus every kind the server defines.
ALTER TABLE connectors DROP CONSTRAINT IF EXISTS connectors_kind_check;
ALTER TABLE connectors ADD CONSTRAINT connectors_kind_check
  CHECK (kind IN ('jira','linear','github','slack','pagerduty','opsgenie','splunk','datadog','otlp',
                  'servicenow_incident','teams','email','sentinel','elastic','chronicle','servicenow','change_webhook'));

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['policies','policy_versions','run_approvals'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant ON %I USING (hf_org_visible(org_id)) WITH CHECK (hf_org_visible(org_id))', t);
  END LOOP;
END $$;
