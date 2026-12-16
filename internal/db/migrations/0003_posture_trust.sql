-- Continuous posture: every finding that appears or disappears between discoveries is an event;
-- a periodic snapshot keeps the score history for trend charts.
CREATE TABLE posture_events (
  id              bigserial PRIMARY KEY,
  org_id          uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  integration_id  uuid REFERENCES integrations(id) ON DELETE SET NULL,
  provider        text NOT NULL,
  target_ref      text NOT NULL,
  target_name     text NOT NULL,
  rule            text NOT NULL,
  severity        text NOT NULL,
  title           text NOT NULL,
  kind            text NOT NULL CHECK (kind IN ('opened','resolved')),
  at              timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX posture_events_org ON posture_events (org_id, at DESC);

CREATE TABLE posture_snapshots (
  org_id    uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  at        timestamptz NOT NULL DEFAULT now(),
  score     int NOT NULL CHECK (score BETWEEN 0 AND 100),
  counts    jsonb NOT NULL DEFAULT '{}',
  PRIMARY KEY (org_id, at)
);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['posture_events','posture_snapshots'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant ON %I USING (hf_org_visible(org_id)) WITH CHECK (hf_org_visible(org_id))', t);
  END LOOP;
END $$;

-- Notifier payload shape: generic JSON, Slack incoming webhook, or Microsoft Teams workflow webhook.
ALTER TABLE notifiers ADD COLUMN format text NOT NULL DEFAULT 'generic' CHECK (format IN ('generic','slack','teams'));
ALTER TABLE notifiers ADD COLUMN posture_alerts boolean NOT NULL DEFAULT true;

-- Trust centre: an opt-in public page with aggregate, non-sensitive assurance data.
ALTER TABLE orgs ADD COLUMN trust_enabled boolean NOT NULL DEFAULT false;
ALTER TABLE orgs ADD COLUMN trust_slug text UNIQUE CHECK (trust_slug ~ '^[a-z0-9][a-z0-9-]{1,62}$');
