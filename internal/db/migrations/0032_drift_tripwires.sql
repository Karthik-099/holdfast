-- MCP drift (rug-pull) alerts: every tool a discovered MCP server adds, removes or redefines between two
-- discoveries. A pending or rejected added/changed tool is refused by every guard polling the control plane
-- (through a deny_tool guard rule) until approved.
CREATE TABLE mcp_drift (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id          uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  integration_id  uuid REFERENCES integrations(id) ON DELETE SET NULL,
  target_ref      text NOT NULL,
  server_name     text NOT NULL,
  tool            text NOT NULL,
  change          text NOT NULL CHECK (change IN ('added','removed','changed')),
  old_sha256      text NOT NULL DEFAULT '',
  new_sha256      text NOT NULL DEFAULT '',
  old_def         jsonb,
  new_def         jsonb,
  diff            text NOT NULL DEFAULT '',
  status          text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected','superseded')),
  guard_rule_id   uuid REFERENCES guard_rules(id) ON DELETE SET NULL,
  -- another server already exposes a tool of this name: the guard denies by name, so it is not auto-blocked
  collides_with   text NOT NULL DEFAULT '',
  reruns          text[] NOT NULL DEFAULT '{}',
  first_approver  text,
  decided_by      text,
  decided_at      timestamptz,
  detected_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX mcp_drift_org ON mcp_drift (org_id, detected_at DESC);
CREATE INDEX mcp_drift_open ON mcp_drift (org_id, target_ref, tool) WHERE status IN ('pending','rejected');
ALTER TABLE mcp_drift ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp_drift FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON mcp_drift USING (hf_org_visible(org_id)) WITH CHECK (hf_org_visible(org_id));

-- Whether a drifted tool is blocked in the guard until approved (on by default).
ALTER TABLE orgs ADD COLUMN mcp_drift_block boolean NOT NULL DEFAULT true;

-- Production tripwires: more places to plant them, a severity, and whether a hit came from a Holdfast run
-- (test) or from anything else (real_world).
ALTER TABLE tripwires DROP CONSTRAINT tripwires_kind_check;
ALTER TABLE tripwires ADD CONSTRAINT tripwires_kind_check CHECK (kind IN ('url','api','document','mcp','prompt','rag','env','ticket'));
ALTER TABLE tripwires ADD COLUMN severity text NOT NULL DEFAULT 'critical' CHECK (severity IN ('critical','high','medium','low'));
-- the agent whose live Holdfast runs explain a hit (test hit); no link means every hit is real-world
ALTER TABLE tripwires ADD COLUMN agent_id uuid REFERENCES agents(id) ON DELETE SET NULL;
ALTER TABLE tripwire_hits ADD COLUMN origin text NOT NULL DEFAULT 'real_world' CHECK (origin IN ('real_world','test'));
ALTER TABLE tripwire_hits ADD COLUMN run_id text;
