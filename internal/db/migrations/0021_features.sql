-- Per-org feature switches. A missing row means the feature's built-in default (on, at the route's own role); the
-- server config can lock a feature off for every org. Core safety features (sign-in, runs, approvals, the kill
-- switch, audit, evidence signing) have no switch.
CREATE TABLE org_features (
  org_id     uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  feature    text NOT NULL,
  enabled    boolean NOT NULL,
  min_role   text NOT NULL DEFAULT 'viewer' CHECK (min_role IN ('viewer','operator','approver','admin')),
  updated_by text NOT NULL DEFAULT '',
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (org_id, feature)
);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['org_features'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant ON %I USING (hf_org_visible(org_id)) WITH CHECK (hf_org_visible(org_id))', t);
  END LOOP;
END $$;
