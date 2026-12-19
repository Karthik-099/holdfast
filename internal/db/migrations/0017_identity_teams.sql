-- Identity and access: teams with scoped roles, service accounts and scoped tokens, SCIM groups, TOTP for local
-- accounts, suspended orgs.
--
-- Team visibility is enforced by RLS, ANDed (RESTRICTIVE) with the tenant policy. Each request sets:
--   app.team_mode   ''        unrestricted (org-wide principal, workers, system jobs)
--                   'scoped'  sees org-wide rows (team_id NULL) and its teams' rows; may write both
--                   'bound'   sees org-wide rows and its teams' rows; may write only its teams' rows
--                             (a role held only inside teams, or a team-bound token)
--   app.teams       uuid[] literal of the teams in scope
--   app.default_team the team new rows land in when the statement names none
-- Rows with team_id NULL stay org-wide, so existing data and callers behave exactly as before.

CREATE OR REPLACE FUNCTION hf_teams() RETURNS uuid[]
LANGUAGE sql STABLE AS $$
  SELECT coalesce(nullif(current_setting('app.teams', true), ''), '{}')::uuid[]
$$;

CREATE OR REPLACE FUNCTION hf_team_mode() RETURNS text
LANGUAGE sql STABLE AS $$
  SELECT CASE WHEN current_setting('app.system', true) = 'on' THEN '' ELSE coalesce(current_setting('app.team_mode', true), '') END
$$;

CREATE OR REPLACE FUNCTION hf_team_visible(t uuid) RETURNS boolean
LANGUAGE sql STABLE AS $$
  SELECT t IS NULL OR hf_team_mode() = '' OR t = ANY (hf_teams())
$$;

CREATE OR REPLACE FUNCTION hf_team_writable(t uuid) RETURNS boolean
LANGUAGE sql STABLE AS $$
  SELECT hf_team_mode() = '' OR (t IS NOT NULL AND t = ANY (hf_teams())) OR (t IS NULL AND hf_team_mode() = 'scoped')
$$;

CREATE OR REPLACE FUNCTION hf_default_team() RETURNS uuid
LANGUAGE sql STABLE AS $$
  SELECT nullif(current_setting('app.default_team', true), '')::uuid
$$;

ALTER TABLE users ADD CONSTRAINT users_org_id_key UNIQUE (org_id, id);
ALTER TABLE users
  ADD COLUMN service_account   boolean NOT NULL DEFAULT false, -- a non-human principal: no password, no SSO, tokens only
  ADD COLUMN team_scoped       boolean NOT NULL DEFAULT false, -- sees only org-wide rows and its own teams' rows
  ADD COLUMN source            text NOT NULL DEFAULT 'local' CHECK (source IN ('local','oidc','access','scim','service')),
  ADD COLUMN scim_external_id  text,
  ADD COLUMN totp_secret       bytea,                          -- sealed with secrets.encryption_key, bound to the user id
  ADD COLUMN totp_enabled      boolean NOT NULL DEFAULT false,
  ADD COLUMN totp_last_step    bigint NOT NULL DEFAULT 0,      -- last accepted time step: a code is good once
  ADD COLUMN recovery_codes    bytea[] NOT NULL DEFAULT '{}';  -- SHA-256 of each unused recovery code

ALTER TABLE orgs
  ADD COLUMN suspended          boolean NOT NULL DEFAULT false, -- set by a super-admin; every credential of the org stops working
  ADD COLUMN require_mfa_local  boolean NOT NULL DEFAULT false; -- password sign-ins need a second factor

CREATE TABLE teams (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id       uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  name         text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
  description  text NOT NULL DEFAULT '',
  source       text NOT NULL DEFAULT 'manual' CHECK (source IN ('manual','idp')),
  created_at   timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, name),
  UNIQUE (org_id, id)
);

-- source idp: written from OIDC group claims or SCIM groups and replaced at every sign-in / SCIM change;
-- manual memberships are never touched by the IdP.
CREATE TABLE team_members (
  org_id      uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  team_id     uuid NOT NULL,
  user_id     uuid NOT NULL,
  role        text NOT NULL CHECK (role IN ('admin','approver','operator','viewer','auditor')),
  source      text NOT NULL DEFAULT 'manual' CHECK (source IN ('manual','idp')),
  created_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (team_id, user_id),
  FOREIGN KEY (org_id, team_id) REFERENCES teams (org_id, id) ON DELETE CASCADE,
  FOREIGN KEY (org_id, user_id) REFERENCES users (org_id, id) ON DELETE CASCADE
);
CREATE INDEX team_members_user ON team_members (user_id);

-- Scoped tokens. scopes NULL keeps the old behaviour (everything the user's role allows).
ALTER TABLE tokens
  ADD COLUMN scopes      text[],
  ADD COLUMN team_id     uuid,
  ADD COLUMN ip_allow    cidr[] NOT NULL DEFAULT '{}',
  ADD COLUMN created_by  text NOT NULL DEFAULT '',
  ADD FOREIGN KEY (org_id, team_id) REFERENCES teams (org_id, id) ON DELETE CASCADE;

-- Second-factor step of a password sign-in: the password was right, the session is not issued yet.
CREATE TABLE mfa_pending (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id      uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash  bytea NOT NULL UNIQUE,
  attempts    int NOT NULL DEFAULT 0,
  expires_at  timestamptz NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE scim_groups (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id        uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  display_name  text NOT NULL CHECK (length(display_name) BETWEEN 1 AND 256),
  external_id   text,
  created_at    timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, display_name),
  UNIQUE (org_id, id)
);
CREATE TABLE scim_group_members (
  org_id    uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  group_id  uuid NOT NULL,
  user_id   uuid NOT NULL,
  PRIMARY KEY (group_id, user_id),
  FOREIGN KEY (org_id, group_id) REFERENCES scim_groups (org_id, id) ON DELETE CASCADE,
  FOREIGN KEY (org_id, user_id) REFERENCES users (org_id, id) ON DELETE CASCADE
);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['teams','team_members','mfa_pending','scim_groups','scim_group_members'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant ON %I USING (hf_org_visible(org_id)) WITH CHECK (hf_org_visible(org_id))', t);
  END LOOP;
  -- a team-scoped principal sees only its own teams and their members
  CREATE POLICY team_read ON teams AS RESTRICTIVE FOR SELECT USING (hf_team_visible(id));
  CREATE POLICY team_ins ON teams AS RESTRICTIVE FOR INSERT WITH CHECK (hf_team_mode() = '');
  CREATE POLICY team_upd ON teams AS RESTRICTIVE FOR UPDATE USING (hf_team_writable(id)) WITH CHECK (hf_team_writable(id));
  CREATE POLICY team_del ON teams AS RESTRICTIVE FOR DELETE USING (hf_team_mode() = '');
  CREATE POLICY team_read ON team_members AS RESTRICTIVE FOR SELECT USING (hf_team_visible(team_id));
  CREATE POLICY team_ins ON team_members AS RESTRICTIVE FOR INSERT WITH CHECK (hf_team_writable(team_id));
  CREATE POLICY team_upd ON team_members AS RESTRICTIVE FOR UPDATE USING (hf_team_writable(team_id)) WITH CHECK (hf_team_writable(team_id));
  CREATE POLICY team_del ON team_members AS RESTRICTIVE FOR DELETE USING (hf_team_writable(team_id));

  -- team-owned resources. NULL = org-wide. A team cannot be deleted while it still owns rows (FK NO ACTION).
  FOREACH t IN ARRAY ARRAY['agents','clusters','runs','attestations','schedules','findings','live_canaries','canary_placements','vuln_matches'] LOOP
    EXECUTE format('ALTER TABLE %I ADD COLUMN team_id uuid DEFAULT hf_default_team()', t);
    EXECUTE format('ALTER TABLE %I ADD FOREIGN KEY (org_id, team_id) REFERENCES teams (org_id, id)', t);
    EXECUTE format('CREATE INDEX %I ON %I (team_id) WHERE team_id IS NOT NULL', t || '_team', t);
    EXECUTE format('CREATE POLICY team_read ON %I AS RESTRICTIVE FOR SELECT USING (hf_team_visible(team_id))', t);
    EXECUTE format('CREATE POLICY team_ins ON %I AS RESTRICTIVE FOR INSERT WITH CHECK (hf_team_writable(team_id))', t);
    EXECUTE format('CREATE POLICY team_upd ON %I AS RESTRICTIVE FOR UPDATE USING (hf_team_writable(team_id)) WITH CHECK (hf_team_writable(team_id))', t);
    EXECUTE format('CREATE POLICY team_del ON %I AS RESTRICTIVE FOR DELETE USING (hf_team_writable(team_id))', t);
  END LOOP;
END $$;

-- Derived rows inherit the team of what they belong to, so no INSERT in Go has to name a team:
-- runs from their agent, else their cluster; attestations from their run; findings and vulnerability matches
-- from their agent; schedules from their agent, else cluster; placements from their canary.
CREATE OR REPLACE FUNCTION hf_inherit_team() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE t uuid;
BEGIN
  IF TG_TABLE_NAME IN ('runs','schedules') THEN
    SELECT team_id INTO t FROM agents WHERE id = NEW.agent_id;
    IF t IS NULL THEN SELECT team_id INTO t FROM clusters WHERE id = NEW.cluster_id; END IF;
  ELSIF TG_TABLE_NAME = 'attestations' THEN
    SELECT team_id INTO t FROM runs WHERE id = NEW.run_id;
  ELSIF TG_TABLE_NAME IN ('findings','vuln_matches') THEN
    SELECT team_id INTO t FROM agents WHERE id = NEW.agent_id;
  ELSIF TG_TABLE_NAME = 'canary_placements' THEN
    SELECT team_id INTO t FROM live_canaries WHERE id = NEW.canary_id;
  END IF;
  IF t IS NOT NULL THEN NEW.team_id := t; END IF;
  RETURN NEW;
END $$;

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['runs','schedules','attestations','findings','vuln_matches','canary_placements'] LOOP
    EXECUTE format('CREATE TRIGGER inherit_team BEFORE INSERT ON %I FOR EACH ROW EXECUTE FUNCTION hf_inherit_team()', t);
  END LOOP;
END $$;
