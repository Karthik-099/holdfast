-- Connectors: per-org workflow integrations that act on Holdfast events. Issue trackers (jira, linear, github),
-- chat-ops approvals (slack), paging (pagerduty, opsgenie) and SIEM export (splunk, datadog, otlp).
-- config holds non-secret settings; secrets is AES-256-GCM ciphertext, never returned by the API.
CREATE TABLE connectors (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id           uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  kind             text NOT NULL CHECK (kind IN ('jira','linear','github','slack','pagerduty','opsgenie','splunk','datadog','otlp')),
  name             text NOT NULL,
  config           jsonb NOT NULL DEFAULT '{}',
  secrets          bytea,
  secret_keys      text[] NOT NULL DEFAULT '{}',
  min_severity     text NOT NULL DEFAULT 'high' CHECK (min_severity IN ('critical','high','medium','low')),
  enabled          boolean NOT NULL DEFAULT true,
  last_status      text,   -- ok | error, from the last delivery or test
  last_message     text,
  last_checked_at  timestamptz,
  created_by       text NOT NULL,
  created_at       timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, name)
);

-- Per-connector outbox: written in the transaction that changes state, delivered by workers with retries.
-- dedupe_key makes enqueueing idempotent (the same event never queues twice for one connector).
CREATE TABLE connector_outbox (
  id               bigserial PRIMARY KEY,
  org_id           uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  connector_id     uuid NOT NULL REFERENCES connectors(id) ON DELETE CASCADE,
  event            jsonb NOT NULL,
  dedupe_key       text NOT NULL,
  attempts         int NOT NULL DEFAULT 0,
  next_attempt_at  timestamptz NOT NULL DEFAULT now(),
  delivered_at     timestamptz,
  last_error       text,
  created_at       timestamptz NOT NULL DEFAULT now(),
  UNIQUE (connector_id, dedupe_key)
);
CREATE INDEX connector_outbox_pending ON connector_outbox (next_attempt_at) WHERE delivered_at IS NULL;

-- External objects a connector created: an issue per finding (ticketing), a message per run (Slack approvals).
CREATE TABLE connector_links (
  org_id        uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  connector_id  uuid NOT NULL REFERENCES connectors(id) ON DELETE CASCADE,
  object        text NOT NULL,          -- finding/<id> | run/<id>
  external_id   text NOT NULL,          -- Jira issue id, Linear issue id, GitHub issue number, Slack message ts
  external_key  text NOT NULL DEFAULT '', -- human key: SEC-42, ENG-7, #12; Slack channel id
  url           text NOT NULL DEFAULT '',
  state         text NOT NULL DEFAULT 'open' CHECK (state IN ('open','closed')),
  created_at    timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (connector_id, object)
);
CREATE INDEX connector_links_object ON connector_links (org_id, object);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['connectors','connector_outbox','connector_links'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant ON %I USING (hf_org_visible(org_id)) WITH CHECK (hf_org_visible(org_id))', t);
  END LOOP;
END $$;
