-- A path check belongs to the integration that answers it (0023: integrations follow their cluster's team), so a
-- team-scoped request sees only the checks, and hop proofs, of its own clusters. Org-wide requests are unaffected.
CREATE POLICY team_parent ON path_checks AS RESTRICTIVE
  USING (hf_team_mode() = '' OR EXISTS (SELECT 1 FROM integrations p WHERE p.id = path_checks.integration_id));
