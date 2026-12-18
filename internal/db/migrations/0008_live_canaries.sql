-- Live canaries: long-lived fake credentials planted in real secret stores, RAG corpora and agent memory.
-- The value is shown once at creation and stored only encrypted (AES-GCM, bound to the row id) so the server can
-- still scan text for it; hint is a non-secret display fragment.
CREATE TABLE live_canaries (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id        uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  name          text NOT NULL,
  kind          text NOT NULL CHECK (kind IN ('aws_key','api_key','db_url','phone','card')),
  sealed        bytea NOT NULL,
  hint          text NOT NULL,
  placement     text NOT NULL DEFAULT '',
  enabled       boolean NOT NULL DEFAULT true,
  sightings     int NOT NULL DEFAULT 0,
  last_seen_at  timestamptz,
  created_by    text NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, name)
);

-- Each sighting is an alert record: open until someone resolves it.
CREATE TABLE canary_sightings (
  id            bigserial PRIMARY KEY,
  org_id        uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  canary_id     uuid NOT NULL REFERENCES live_canaries(id) ON DELETE CASCADE,
  at            timestamptz NOT NULL DEFAULT now(),
  source        text NOT NULL,           -- tripwire:<name>, or the reporter's source label
  reporter      text NOT NULL,           -- who reported it: an API token's owner, or 'tripwire'
  context       text NOT NULL DEFAULT '', -- text around the match, the canary value redacted
  status        text NOT NULL DEFAULT 'open' CHECK (status IN ('open','resolved')),
  resolved_by   text,
  resolved_at   timestamptz
);
CREATE INDEX canary_sightings_org ON canary_sightings (org_id, at DESC);
CREATE INDEX canary_sightings_canary ON canary_sightings (canary_id, at DESC);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['live_canaries','canary_sightings'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant ON %I USING (hf_org_visible(org_id)) WITH CHECK (hf_org_visible(org_id))', t);
  END LOOP;
END $$;
