-- Scenarios an org approves from its own drafts (source 'org:<id>') are tenant data: names and YAML can describe
-- that org's agents. Built-in scenarios stay readable by every org; only the system loader may write them.
ALTER TABLE scenarios ENABLE ROW LEVEL SECURITY;
ALTER TABLE scenarios FORCE ROW LEVEL SECURITY;
CREATE POLICY shared_read ON scenarios FOR SELECT USING (source NOT LIKE 'org:%');
CREATE POLICY tenant ON scenarios
  USING (current_setting('app.system', true) = 'on' OR source = 'org:' || current_setting('app.org_id', true))
  WITH CHECK (current_setting('app.system', true) = 'on' OR source = 'org:' || current_setting('app.org_id', true));
