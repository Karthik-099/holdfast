-- Chokepoint fixes and detection coverage for attack paths (internal/server/pathfixes.go). A path fix becomes a
-- mitigation of the finding behind the path's breaching run: guard rules are applied by Holdfast as before; an
-- infra fix (RBAC, NetworkPolicy, IAM deny, an owner's guardrail) is code for the owner's pipeline, recorded as
-- awaiting_pipeline until someone verifies it by re-attack. path_detections records, per path and technique,
-- whether the SIEM alerted when the step ran.
ALTER TABLE finding_fixes DROP CONSTRAINT finding_fixes_kind_check;
ALTER TABLE finding_fixes ADD CONSTRAINT finding_fixes_kind_check
  CHECK (kind IN ('guard','egress','approval','dlp','prompt','infra'));
ALTER TABLE finding_fixes DROP CONSTRAINT finding_fixes_status_check;
ALTER TABLE finding_fixes ADD CONSTRAINT finding_fixes_status_check
  CHECK (status IN ('pending_approval','applied','awaiting_pipeline','rejected','verifying','verified','failed','not_verified'));

CREATE TABLE path_detections (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id         uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  path_id        text NOT NULL CHECK (length(path_id) <= 64),
  technique_id   text NOT NULL CHECK (length(technique_id) <= 64),
  status         text NOT NULL CHECK (status IN ('seen','not_seen','unknown')),
  reference_url  text NOT NULL DEFAULT '' CHECK (length(reference_url) <= 500),
  note           text NOT NULL DEFAULT '' CHECK (length(note) <= 500),
  recorded_by    text NOT NULL,
  recorded_at    timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, path_id, technique_id)
);
ALTER TABLE path_detections ENABLE ROW LEVEL SECURITY;
ALTER TABLE path_detections FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON path_detections USING (hf_org_visible(org_id)) WITH CHECK (hf_org_visible(org_id));
