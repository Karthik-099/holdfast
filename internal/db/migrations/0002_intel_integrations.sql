-- Compliance controls are loaded from content packs (content/compliance/*.yaml), not compiled in.
CREATE TABLE compliance_controls (
  id              text PRIMARY KEY,          -- FRAMEWORK:CONTROL, e.g. SOC2:CC6.6
  framework       text NOT NULL,
  framework_name  text NOT NULL,
  title           text NOT NULL,
  evidences       text NOT NULL,
  loaded_at       timestamptz NOT NULL DEFAULT now()
);

-- Live threat intel, global (public data). One row per vulnerability, merged across sources by CVE id.
CREATE TABLE intel_items (
  id              text PRIMARY KEY,          -- CVE id when known, else the source id (GHSA-..., PYSEC-...)
  aliases         text[] NOT NULL DEFAULT '{}',
  sources         text[] NOT NULL DEFAULT '{}',
  title           text NOT NULL DEFAULT '',
  summary         text NOT NULL DEFAULT '',
  severity        text NOT NULL DEFAULT 'unknown' CHECK (severity IN ('critical','high','medium','low','unknown')),
  cvss            numeric(3,1),
  published       timestamptz,
  modified        timestamptz,
  kev             boolean NOT NULL DEFAULT false,  -- on CISA's Known Exploited Vulnerabilities list
  kev_added       date,
  kev_due         date,
  ransomware      boolean NOT NULL DEFAULT false,
  packages        jsonb NOT NULL DEFAULT '[]',
  refs            text[] NOT NULL DEFAULT '{}',
  tags            text[] NOT NULL DEFAULT '{}',    -- watchlist themes that matched (mcp, llm-framework, ...)
  first_seen      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX intel_published ON intel_items (published DESC NULLS LAST);
CREATE INDEX intel_tags ON intel_items USING gin (tags);
CREATE INDEX intel_aliases ON intel_items USING gin (aliases);

CREATE TABLE intel_sync (
  source          text PRIMARY KEY,
  last_attempt    timestamptz,
  last_success    timestamptz,
  last_error      text,
  last_count      int NOT NULL DEFAULT 0,
  total_count     int NOT NULL DEFAULT 0
);

-- Integrations run inside the customer's runner (credentials stay in their environment).
-- config holds non-secret settings; secrets is AES-256-GCM ciphertext, never returned by the API.
CREATE TABLE integrations (
  id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id               uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  cluster_id           uuid NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
  provider             text NOT NULL,
  name                 text NOT NULL,
  config               jsonb NOT NULL DEFAULT '{}',
  secrets              bytea,
  secret_keys          text[] NOT NULL DEFAULT '{}', -- names of stored secret fields, so the UI can show "set"
  enabled              boolean NOT NULL DEFAULT true,
  discover_interval_secs int NOT NULL DEFAULT 3600 CHECK (discover_interval_secs >= 60),
  next_discovery_at    timestamptz NOT NULL DEFAULT now(),
  last_status          text,                 -- ok | error
  last_message         text,
  last_checked_at      timestamptz,
  created_by           text NOT NULL,
  created_at           timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, name)
);

CREATE TABLE integration_tasks (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id          uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  cluster_id      uuid NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
  integration_id  uuid NOT NULL REFERENCES integrations(id) ON DELETE CASCADE,
  kind            text NOT NULL CHECK (kind IN ('test','discover')),
  status          text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','running','completed','failed')),
  result          jsonb,
  error           text,
  attempts        int NOT NULL DEFAULT 0,
  lease_until     timestamptz,
  requested_by    text NOT NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  finished_at     timestamptz
);
CREATE INDEX tasks_dispatch ON integration_tasks (cluster_id, created_at) WHERE status IN ('queued','running');

-- Inventory of agent workloads, MCP servers and hosts found by discovery.
CREATE TABLE targets (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id          uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  cluster_id      uuid NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
  integration_id  uuid NOT NULL REFERENCES integrations(id) ON DELETE CASCADE,
  provider        text NOT NULL,
  kind            text NOT NULL,             -- k8s-deployment, mcp-server, host-process, aws-lambda, ...
  name            text NOT NULL,
  ref             text NOT NULL,             -- stable identity within the integration
  attributes      jsonb NOT NULL DEFAULT '{}',
  signals         text[] NOT NULL DEFAULT '{}',  -- why we think it is an AI agent
  findings        jsonb NOT NULL DEFAULT '[]',   -- static risks spotted during discovery
  first_seen      timestamptz NOT NULL DEFAULT now(),
  last_seen       timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, integration_id, ref)
);
CREATE INDEX targets_org ON targets (org_id, last_seen DESC);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['integrations','integration_tasks','targets'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant ON %I USING (hf_org_visible(org_id)) WITH CHECK (hf_org_visible(org_id))', t);
  END LOOP;
END $$;

-- The schedule floor is now configuration (workers.min_schedule_interval); keep only a sanity floor here.
ALTER TABLE schedules DROP CONSTRAINT schedules_interval_secs_check;
ALTER TABLE schedules ADD CONSTRAINT schedules_interval_secs_check CHECK (interval_secs >= 60);
