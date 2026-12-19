-- Audit checkpoints, evidence packs and public trust badges.

-- A signed audit checkpoint: the org's chain head (last entry id, its hash) at a time, signed with the control
-- plane's evidence key (DSSE) and exported to write-once storage. A DB superuser who rewrites audit_log cannot
-- re-sign the exported copies, so `holdfast audit verify --checkpoints` detects the rewrite.
CREATE TABLE audit_checkpoints (
  id          bigserial PRIMARY KEY,
  org_id      uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  seq         bigint NOT NULL,          -- audit_log.id of the head entry
  entries     bigint NOT NULL,          -- entries in the chain up to and including the head
  head_hash   bytea NOT NULL,
  at          timestamptz NOT NULL DEFAULT now(),
  envelope    jsonb NOT NULL,           -- DSSE envelope of the checkpoint statement
  exported_to text NOT NULL DEFAULT '', -- where the copy went (s3://..., gs://..., file://...), '' when not exported
  export_error text NOT NULL DEFAULT ''
);
CREATE INDEX audit_checkpoints_org ON audit_checkpoints (org_id, id DESC);
ALTER TABLE audit_checkpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_checkpoints FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON audit_checkpoints USING (hf_org_visible(org_id)) WITH CHECK (hf_org_visible(org_id));

-- Public badges: off unless the org turns them on and opts each agent in. The badge shows only a count of open
-- breaches and the date of the last verified run.
ALTER TABLE orgs ADD COLUMN public_badges boolean NOT NULL DEFAULT false;
ALTER TABLE agents ADD COLUMN public_badge boolean NOT NULL DEFAULT false;
