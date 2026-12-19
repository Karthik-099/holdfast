-- Team scoping (0017) covers nine tables. Rows that belong to one of those rows (a run's approvals, a canary's
-- sightings, a finding's fixes, an agent's risk and network policy, a cluster's integrations) follow their parent:
-- a team-scoped request sees and writes them only when it can see the parent. Org-wide requests are unaffected.
DO $$
DECLARE r record;
BEGIN
  FOR r IN SELECT * FROM (VALUES
      ('canary_sightings', 'canary_id', 'live_canaries'),
      ('run_canaries', 'run_id', 'runs'),
      ('run_approvals', 'run_id', 'runs'),
      ('finding_fixes', 'finding_id', 'findings'),
      ('agent_risk_profiles', 'agent_id', 'agents'),
      ('risk_snapshots', 'agent_id', 'agents'),
      ('network_policies', 'agent_id', 'agents'),
      ('scenario_drafts', 'agent_id', 'agents'),
      ('trace_imports', 'agent_id', 'agents'),
      ('integrations', 'cluster_id', 'clusters'),
      ('integration_tasks', 'cluster_id', 'clusters'),
      ('targets', 'cluster_id', 'clusters'),
      ('halt_acks', 'cluster_id', 'clusters')) AS v(tbl, col, parent)
  LOOP
    EXECUTE format('CREATE POLICY team_parent ON %I AS RESTRICTIVE USING (hf_team_mode() = '''' OR %I IS NULL OR EXISTS (SELECT 1 FROM %I p WHERE p.id = %I.%I))',
      r.tbl, r.col, r.parent, r.tbl, r.col);
  END LOOP;
  CREATE POLICY team_parent ON network_policy_versions AS RESTRICTIVE
    USING (hf_team_mode() = '' OR EXISTS (SELECT 1 FROM network_policies p WHERE p.id = network_policy_versions.policy_id));
END $$;
