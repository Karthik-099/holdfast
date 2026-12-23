-- Prompt-to-crown-jewel attack paths. Paths are computed on read from inventory, runs and these two tables:
-- path_checks holds each "ask the cloud" check of one hop (a Kubernetes SubjectAccessReview or an IAM policy
-- simulation) with the runner's signed answer (a DSSE in-toto hop proof); imported_paths holds paths from other
-- tools, as plain data.
CREATE TABLE path_checks (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id          uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  check_key       text NOT NULL,             -- paths.Check.Key(): the same check across rebuilds
  integration_id  uuid NOT NULL REFERENCES integrations(id) ON DELETE CASCADE,
  provider        text NOT NULL CHECK (provider IN ('kubernetes','aws')),
  identity        text NOT NULL,
  action          text NOT NULL,
  resource        text NOT NULL DEFAULT '',
  namespace       text NOT NULL DEFAULT '',
  name            text NOT NULL DEFAULT '',
  technique_id    text NOT NULL,
  edge            text NOT NULL,
  status          text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','done','failed')),
  decision        text CHECK (decision IN ('allowed','denied')),
  reason          text NOT NULL DEFAULT '',
  envelope        jsonb,                     -- the signed hop proof, verifiable with holdfast verify
  error           text,
  requested_by    text NOT NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  checked_at      timestamptz
);
CREATE INDEX path_checks_key ON path_checks (org_id, check_key, checked_at DESC);
ALTER TABLE integration_tasks ADD COLUMN check_id uuid REFERENCES path_checks(id) ON DELETE CASCADE;

CREATE TABLE imported_paths (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id       uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  source       text NOT NULL,
  external_id  text NOT NULL,
  path         jsonb NOT NULL,               -- one paths.ExternalPath
  imported_by  text NOT NULL,
  imported_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, source, external_id)
);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['path_checks','imported_paths'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant ON %I USING (hf_org_visible(org_id)) WITH CHECK (hf_org_visible(org_id))', t);
  END LOOP;
END $$;
