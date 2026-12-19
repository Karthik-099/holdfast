-- Live vulnerability feed, part 2: matches against each org's AI inventory, test requests, policy drafts,
-- per-org role mapping for vulnerability work, and imported scanner findings.

-- Feed records gain FIRST EPSS scores; packages[].ranges (jsonb) carries affected version ranges.
ALTER TABLE intel_items ADD COLUMN epss numeric(6,5), ADD COLUMN epss_percentile numeric(6,5), ADD COLUMN epss_at date;
-- HTTP cache validators per source, so an unchanged feed document costs one 304.
ALTER TABLE intel_sync ADD COLUMN etag text, ADD COLUMN last_modified text;

-- One row per (vulnerability, asset): the test request. Assignee is a user; team is free text until Teams land.
CREATE TABLE vuln_matches (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id         uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  vuln_id        text NOT NULL REFERENCES intel_items(id) ON DELETE CASCADE,
  asset_kind     text NOT NULL CHECK (asset_kind IN ('agent','package','mcp-server','model','image')),
  asset_ref      text NOT NULL,
  asset_name     text NOT NULL,
  agent_id       uuid REFERENCES agents(id) ON DELETE SET NULL,
  component      jsonb NOT NULL DEFAULT '{}',
  match_reason   text NOT NULL,
  confirmed      boolean NOT NULL DEFAULT false,   -- the deployed version was checked against an affected range
  severity       text NOT NULL,
  urgent         boolean NOT NULL DEFAULT false,   -- on CISA KEV or CVSS >= 9
  status         text NOT NULL DEFAULT 'new' CHECK (status IN ('new','triaged','testing','mitigated','not_affected','accepted')),
  assignee       uuid REFERENCES users(id) ON DELETE SET NULL,
  team           text NOT NULL DEFAULT '',
  note           text NOT NULL DEFAULT '',
  due_at         timestamptz,
  escalated_at   timestamptz,
  drafts         jsonb NOT NULL DEFAULT '[]',      -- generated mitigation policies (vulnplan.Draft)
  test_plan      jsonb NOT NULL DEFAULT '{}',      -- generated test plan (vulnplan.TestPlan)
  policy_status  text NOT NULL DEFAULT 'draft' CHECK (policy_status IN ('draft','approved','rejected')),
  policy_decided_by text,
  policy_decided_at timestamptz,
  run_ids        text[] NOT NULL DEFAULT '{}',
  test_result    text CHECK (test_result IN ('HELD','BREACHED')),
  finding_id     uuid REFERENCES findings(id) ON DELETE SET NULL,
  created_at     timestamptz NOT NULL DEFAULT now(),
  updated_at     timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, vuln_id, asset_kind, asset_ref)
);
CREATE INDEX vuln_matches_org_status ON vuln_matches (org_id, status, due_at);
CREATE INDEX vuln_matches_runs ON vuln_matches USING gin (run_ids);

-- Which roles may do what with vulnerabilities, per org. Missing actions use the built-in defaults.
ALTER TABLE orgs ADD COLUMN vuln_settings jsonb NOT NULL DEFAULT '{}';

-- Findings imported from general scanners (ZAP, Nuclei, Metasploit, Burp, Trivy, Grype, SARIF).
CREATE TABLE scan_imports (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id       uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  tool         text NOT NULL,
  filename     text NOT NULL DEFAULT '',
  agent_id     uuid REFERENCES agents(id) ON DELETE SET NULL,
  total        int NOT NULL DEFAULT 0,
  new_count    int NOT NULL DEFAULT 0,
  uploaded_by  text NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE scan_findings (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id         uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  import_id      uuid NOT NULL REFERENCES scan_imports(id) ON DELETE CASCADE,
  tool           text NOT NULL,
  fingerprint    text NOT NULL,
  rule_id        text NOT NULL DEFAULT '',
  title          text NOT NULL,
  severity       text NOT NULL CHECK (severity IN ('critical','high','medium','low','info')),
  cwe            text NOT NULL DEFAULT '',
  cves           text[] NOT NULL DEFAULT '{}',
  host           text NOT NULL DEFAULT '',
  location       text NOT NULL DEFAULT '',
  component      text NOT NULL DEFAULT '',
  version        text NOT NULL DEFAULT '',
  fixed          text NOT NULL DEFAULT '',
  description    text NOT NULL DEFAULT '',
  attack_classes text[] NOT NULL DEFAULT '{}',     -- prove attack classes; empty: not an AI-agent finding
  scenarios      text[] NOT NULL DEFAULT '{}',     -- scenarios that would prove it
  agent_id       uuid REFERENCES agents(id) ON DELETE SET NULL,
  status         text NOT NULL DEFAULT 'open' CHECK (status IN ('open','accepted','fixed')),
  seen           int NOT NULL DEFAULT 1,
  first_seen     timestamptz NOT NULL DEFAULT now(),
  last_seen      timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, tool, fingerprint)
);
CREATE INDEX scan_findings_org ON scan_findings (org_id, status, severity);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['vuln_matches','scan_imports','scan_findings'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant ON %I USING (hf_org_visible(org_id)) WITH CHECK (hf_org_visible(org_id))', t);
  END LOOP;
END $$;
