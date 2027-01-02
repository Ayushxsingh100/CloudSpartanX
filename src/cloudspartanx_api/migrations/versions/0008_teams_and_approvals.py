"""Phase 22: organisations, teams, more roles, invitations, environments and rules for approvals.

Plain SQL migration. It runs up, down and up again, and keeps the data that is there.
"""

from __future__ import annotations

from alembic import op

revision = "0008_teams_and_approvals"
down_revision = "0007_ai_tasks_and_chat"
branch_labels = None
depends_on = None

UP_SQL = """
-- ---- People ----------------------------------------------------------------------------------
ALTER TABLE users ADD COLUMN signed_out_at timestamptz NULL;

ALTER TABLE members DROP CONSTRAINT members_role_check;
ALTER TABLE members ADD CONSTRAINT members_role_check CHECK (role IN
  ('owner', 'approver', 'viewer', 'analyst', 'engineer', 'auditor', 'automation'));

-- ---- Organisations ---------------------------------------------------------------------------
CREATE TABLE organisations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 120),
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE organisation_admins (
  organisation_id uuid NOT NULL REFERENCES organisations(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  PRIMARY KEY (organisation_id, user_id)
);
-- A person an owner switched off for every project of the organisation.
CREATE TABLE organisation_blocked (
  organisation_id uuid NOT NULL REFERENCES organisations(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (organisation_id, user_id)
);
ALTER TABLE projects ADD COLUMN organisation_id uuid NULL REFERENCES organisations(id);

-- Every old project goes into an organisation of its (first) owner.
DO $$
DECLARE
  p record;
  v_org uuid;
BEGIN
  FOR p IN
    SELECT pr.id, (SELECT m.user_id FROM members m WHERE m.project_id = pr.id AND m.role = 'owner'
                   ORDER BY m.created_at, m.user_id LIMIT 1) AS owner
    FROM projects pr ORDER BY pr.created_at, pr.id
  LOOP
    v_org := NULL;
    IF p.owner IS NOT NULL THEN
      SELECT organisation_id INTO v_org FROM organisation_admins WHERE user_id = p.owner LIMIT 1;
    END IF;
    IF v_org IS NULL THEN
      INSERT INTO organisations (name) SELECT left(coalesce(
        (SELECT display_name FROM users WHERE id = p.owner), 'Organisation'), 120)
        RETURNING id INTO v_org;
      IF p.owner IS NOT NULL THEN
        INSERT INTO organisation_admins VALUES (v_org, p.owner);
      END IF;
    END IF;
    UPDATE projects SET organisation_id = v_org WHERE id = p.id;
  END LOOP;
END
$$;

-- A project made without an organisation goes into the one of the person who makes it.
CREATE OR REPLACE FUNCTION csx_project_organisation() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_user uuid := csx_current_user_id();
BEGIN
  IF NEW.organisation_id IS NOT NULL THEN
    IF v_user IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organisation_admins
        WHERE organisation_id = NEW.organisation_id AND user_id = v_user) THEN
      RAISE EXCEPTION 'not an owner of this organisation' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('org:' || coalesce(v_user::text, ''), 0));
  SELECT a.organisation_id INTO NEW.organisation_id FROM organisation_admins a
    JOIN organisations o ON o.id = a.organisation_id
    WHERE a.user_id = v_user ORDER BY o.created_at, o.id LIMIT 1;
  IF NEW.organisation_id IS NULL THEN
    INSERT INTO organisations (name) VALUES (left(coalesce(
      (SELECT display_name FROM users WHERE id = v_user), 'Organisation'), 120))
      RETURNING id INTO NEW.organisation_id;
    IF v_user IS NOT NULL THEN
      INSERT INTO organisation_admins VALUES (NEW.organisation_id, v_user);
    END IF;
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER projects_organisation BEFORE INSERT ON projects
  FOR EACH ROW EXECUTE FUNCTION csx_project_organisation();
ALTER TABLE projects ALTER COLUMN organisation_id SET NOT NULL;

-- ---- Teams -------------------------------------------------------------------------------------
CREATE TABLE teams (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organisation_id uuid NOT NULL REFERENCES organisations(id) ON DELETE CASCADE,
  name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 120),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organisation_id, name)
);
CREATE TABLE team_members (
  team_id uuid NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  source text NOT NULL DEFAULT 'manual' CHECK (source IN ('manual', 'group')),
  PRIMARY KEY (team_id, user_id)
);
CREATE TABLE team_projects (
  team_id uuid NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
  project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  role text NOT NULL CHECK (role IN
    ('owner', 'approver', 'viewer', 'analyst', 'engineer', 'auditor')),
  PRIMARY KEY (team_id, project_id)
);
-- A group of a sign-in provider gives a team, only as an owner has set it.
CREATE TABLE team_groups (
  team_id uuid NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
  provider text NOT NULL CHECK (char_length(provider) BETWEEN 1 AND 40),
  group_name text NOT NULL CHECK (char_length(group_name) BETWEEN 1 AND 200),
  PRIMARY KEY (team_id, provider, group_name)
);

CREATE OR REPLACE FUNCTION csx_team_project() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM teams t JOIN projects p USING (organisation_id)
                 WHERE t.id = NEW.team_id AND p.id = NEW.project_id) THEN
    RAISE EXCEPTION 'the team and the project are not of one organisation';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER team_projects_same BEFORE INSERT OR UPDATE ON team_projects
  FOR EACH ROW EXECUTE FUNCTION csx_team_project();

-- ---- Who may do what ---------------------------------------------------------------------------
-- The roles of one person in one project: their own and those of all their teams.
CREATE OR REPLACE FUNCTION csx_roles_raw(p_project_id uuid, p_user_id uuid) RETURNS text[]
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT CASE WHEN EXISTS (
      SELECT 1 FROM organisation_blocked b JOIN projects p USING (organisation_id)
      WHERE p.id = p_project_id AND b.user_id = p_user_id)
    THEN '{}'::text[]
    ELSE coalesce((SELECT array_agg(DISTINCT r.role ORDER BY r.role) FROM (
      SELECT m.role FROM members m
        WHERE m.project_id = p_project_id AND m.user_id = p_user_id
      UNION ALL
      SELECT tp.role FROM team_projects tp JOIN team_members tm USING (team_id)
        WHERE tp.project_id = p_project_id AND tm.user_id = p_user_id) r), '{}'::text[])
  END;
$$;
CREATE OR REPLACE FUNCTION csx_is_member(p_project_id uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT cardinality(csx_roles_raw(p_project_id, csx_current_user_id())) > 0;
$$;
-- The roles of another person are shown only to somebody in the same project.
CREATE OR REPLACE FUNCTION csx_roles_of(p_project_id uuid, p_user_id uuid) RETURNS text[]
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT CASE WHEN p_user_id = csx_current_user_id() OR csx_is_member(p_project_id)
    THEN csx_roles_raw(p_project_id, p_user_id) ELSE '{}'::text[] END;
$$;
CREATE OR REPLACE FUNCTION csx_has_role(p_project_id uuid, p_roles text[]) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT csx_roles_raw(p_project_id, csx_current_user_id()) && p_roles;
$$;
-- The same table as RIGHTS in cloudspartanx_api/auth.py. A test compares them.
CREATE OR REPLACE FUNCTION csx_right_roles(p_right text) RETURNS text[]
LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE p_right
    WHEN 'read' THEN '{owner,approver,viewer,analyst,engineer,auditor,automation}'::text[]
    WHEN 'audit' THEN '{owner,approver,auditor}'::text[]
    WHEN 'write_ops' THEN '{owner,approver,engineer,automation}'::text[]
    WHEN 'triage' THEN '{owner,approver,analyst}'::text[]
    WHEN 'rules_write' THEN '{owner,approver,analyst}'::text[]
    WHEN 'rules_switch' THEN '{owner,approver}'::text[]
    WHEN 'decide' THEN '{owner,approver}'::text[]
    WHEN 'admin' THEN '{owner}'::text[]
    ELSE '{}'::text[]
  END;
$$;
CREATE OR REPLACE FUNCTION csx_can(p_project_id uuid, p_right text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT csx_has_role(p_project_id, csx_right_roles(p_right));
$$;
CREATE OR REPLACE FUNCTION csx_member_count(p_project_id uuid) RETURNS integer
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT CASE WHEN csx_is_member(p_project_id) THEN count(*)::integer ELSE 0 END FROM (
    SELECT user_id FROM members WHERE project_id = p_project_id AND role <> 'automation'
    UNION
    SELECT tm.user_id FROM team_projects tp JOIN team_members tm USING (team_id)
      WHERE tp.project_id = p_project_id) people;
$$;
CREATE OR REPLACE FUNCTION csx_shares_project(p_user_id uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT EXISTS (SELECT 1 FROM projects p WHERE csx_is_member(p.id)
    AND cardinality(csx_roles_raw(p.id, p_user_id)) > 0)
  OR EXISTS (
    SELECT 1 FROM organisation_admins a WHERE a.user_id = csx_current_user_id() AND (
      EXISTS (SELECT 1 FROM organisation_blocked b
              WHERE b.organisation_id = a.organisation_id AND b.user_id = p_user_id)
      OR EXISTS (SELECT 1 FROM teams t JOIN team_members tm ON tm.team_id = t.id
                 WHERE t.organisation_id = a.organisation_id AND tm.user_id = p_user_id)));
$$;
CREATE OR REPLACE FUNCTION csx_org_admin(p_org uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT EXISTS (SELECT 1 FROM organisation_admins
                 WHERE organisation_id = p_org AND user_id = csx_current_user_id());
$$;
CREATE OR REPLACE FUNCTION csx_org_visible(p_org uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT csx_org_admin(p_org)
    OR EXISTS (SELECT 1 FROM projects p WHERE p.organisation_id = p_org AND csx_is_member(p.id))
    OR EXISTS (SELECT 1 FROM teams t JOIN team_members m ON m.team_id = t.id
               WHERE t.organisation_id = p_org AND m.user_id = csx_current_user_id()
                 AND NOT EXISTS (SELECT 1 FROM organisation_blocked b WHERE
                   b.organisation_id = p_org AND b.user_id = m.user_id));
$$;
CREATE OR REPLACE FUNCTION csx_team_org(p_team uuid) RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT organisation_id FROM teams WHERE id = p_team;
$$;
CREATE OR REPLACE FUNCTION csx_create_organisation(p_name text) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_id uuid;
BEGIN
  IF csx_current_user_id() IS NULL THEN RAISE EXCEPTION 'nobody is signed in'; END IF;
  INSERT INTO organisations (name) VALUES (p_name) RETURNING id INTO v_id;
  INSERT INTO organisation_admins VALUES (v_id, csx_current_user_id());
  RETURN v_id;
END;
$$;
CREATE OR REPLACE FUNCTION csx_person_kind(p_user_id uuid) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT provider FROM users WHERE id = p_user_id;
$$;
CREATE OR REPLACE FUNCTION csx_signed_out_at(p_user_id uuid) RETURNS timestamptz
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT signed_out_at FROM users WHERE id = p_user_id;
$$;
CREATE OR REPLACE FUNCTION csx_sign_out_everywhere() RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_count integer;
BEGIN
  IF csx_current_user_id() IS NULL THEN RAISE EXCEPTION 'nobody is signed in'; END IF;
  UPDATE users SET signed_out_at = clock_timestamp() WHERE id = csx_current_user_id();
  UPDATE api_tokens SET revoked_at = now()
    WHERE user_id = csx_current_user_id() AND revoked_at IS NULL;
  GET DIAGNOSTICS v_count = ROW_COUNT;
  RETURN v_count;
END;
$$;
CREATE OR REPLACE FUNCTION csx_sign_in_with(p_provider text, p_subject text, p_name text)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_id uuid;
BEGIN
  IF p_provider IN ('local', 'automation', 'supabase') THEN
    RAISE EXCEPTION 'this provider name is reserved';
  END IF;
  INSERT INTO users (provider, provider_subject, display_name)
    VALUES (p_provider, p_subject, p_name)
    ON CONFLICT (provider, provider_subject) DO UPDATE SET display_name = EXCLUDED.display_name
    RETURNING id INTO v_id;
  RETURN v_id;
END;
$$;
-- The groups of the signed-in person decide the team memberships that came from groups.
CREATE OR REPLACE FUNCTION csx_sync_groups(p_provider text, p_groups text[]) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
  DELETE FROM team_members m WHERE m.user_id = csx_current_user_id() AND m.source = 'group'
    AND EXISTS (SELECT 1 FROM team_groups g WHERE g.team_id = m.team_id AND g.provider = p_provider)
    AND NOT EXISTS (SELECT 1 FROM team_groups g WHERE g.team_id = m.team_id
      AND g.provider = p_provider AND g.group_name = ANY (p_groups));
  INSERT INTO team_members (team_id, user_id, source)
    SELECT DISTINCT g.team_id, csx_current_user_id(), 'group' FROM team_groups g
    WHERE g.provider = p_provider AND g.group_name = ANY (p_groups)
    ON CONFLICT DO NOTHING;
END;
$$;

-- ---- Tokens for programs -----------------------------------------------------------------------
CREATE OR REPLACE FUNCTION csx_create_automation(
  p_project_id uuid, p_name text, p_token_hash text, p_expires timestamptz
) RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_user uuid;
  v_token uuid;
BEGIN
  IF NOT csx_can(p_project_id, 'admin') THEN RAISE EXCEPTION 'only an owner'; END IF;
  INSERT INTO users (provider, provider_subject, display_name)
    VALUES ('automation', left(p_token_hash, 32), p_name) RETURNING id INTO v_user;
  INSERT INTO members (project_id, user_id, role) VALUES (p_project_id, v_user, 'automation');
  INSERT INTO api_tokens (user_id, token_hash, label, project_id, expires_at)
    VALUES (v_user, p_token_hash, p_name, p_project_id, p_expires) RETURNING id INTO v_token;
  RETURN v_token;
END;
$$;
CREATE OR REPLACE FUNCTION csx_automation_tokens(p_project_id uuid)
RETURNS TABLE (id uuid, name text, expires_at timestamptz, revoked_at timestamptz,
               created_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT t.id, t.label, t.expires_at, t.revoked_at, t.created_at
  FROM api_tokens t JOIN users u ON u.id = t.user_id
  WHERE t.project_id = p_project_id AND u.provider = 'automation'
    AND csx_can(p_project_id, 'admin')
  ORDER BY t.created_at, t.id;
$$;
CREATE OR REPLACE FUNCTION csx_end_automation(p_project_id uuid, p_token uuid) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_user uuid;
BEGIN
  IF NOT csx_can(p_project_id, 'admin') THEN RAISE EXCEPTION 'only an owner'; END IF;
  UPDATE api_tokens t SET revoked_at = coalesce(t.revoked_at, now()) FROM users u
    WHERE t.id = p_token AND t.project_id = p_project_id AND u.id = t.user_id
      AND u.provider = 'automation' RETURNING t.user_id INTO v_user;
  IF v_user IS NULL THEN RETURN false; END IF;
  DELETE FROM members WHERE project_id = p_project_id AND user_id = v_user;
  RETURN true;
END;
$$;

-- A person who leaves does not leave an organisation with nobody to manage it.
CREATE OR REPLACE FUNCTION csx_hand_over_organisations() RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  o record;
  v_next uuid;
BEGIN
  FOR o IN SELECT organisation_id AS id FROM organisation_admins
           WHERE user_id = csx_current_user_id() LOOP
    IF EXISTS (SELECT 1 FROM organisation_admins WHERE organisation_id = o.id
               AND user_id <> csx_current_user_id()) THEN CONTINUE; END IF;
    SELECT m.user_id INTO v_next FROM members m JOIN projects p ON p.id = m.project_id
      WHERE p.organisation_id = o.id AND m.role = 'owner' AND m.user_id <> csx_current_user_id()
      ORDER BY m.created_at, m.user_id LIMIT 1;
    IF v_next IS NOT NULL THEN
      INSERT INTO organisation_admins VALUES (o.id, v_next);
    ELSIF NOT EXISTS (SELECT 1 FROM projects WHERE organisation_id = o.id) THEN
      DELETE FROM organisations WHERE id = o.id;
    END IF;
  END LOOP;
END;
$$;
REVOKE EXECUTE ON FUNCTION csx_hand_over_organisations() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION csx_hand_over_organisations() TO csx_api;

-- Switching a person off must not leave a project without an administrator.
CREATE OR REPLACE FUNCTION csx_block_leaves_no_owner(p_org uuid, p_user uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT csx_org_admin(p_org) AND EXISTS (
    SELECT 1 FROM projects p
    JOIN members mine ON mine.project_id = p.id AND mine.user_id = p_user AND mine.role = 'owner'
    WHERE p.organisation_id = p_org AND NOT EXISTS (
      SELECT 1 FROM members m WHERE m.project_id = p.id AND m.role = 'owner'
        AND m.user_id <> p_user AND NOT EXISTS (SELECT 1 FROM organisation_blocked b
          WHERE b.organisation_id = p_org AND b.user_id = m.user_id)));
$$;
REVOKE EXECUTE ON FUNCTION csx_block_leaves_no_owner(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION csx_block_leaves_no_owner(uuid, uuid) TO csx_api;

-- ---- Invitations -------------------------------------------------------------------------------
CREATE TABLE invitations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  code_hash text NOT NULL UNIQUE CHECK (char_length(code_hash) = 64),
  role text NOT NULL CHECK (role IN
    ('owner', 'approver', 'viewer', 'analyst', 'engineer', 'auditor')),
  created_by uuid NULL REFERENCES users(id) ON DELETE SET NULL,
  expires_at timestamptz NOT NULL,
  used_at timestamptz NULL,
  used_by uuid NULL REFERENCES users(id) ON DELETE SET NULL,
  revoked_at timestamptz NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
-- The only way in for a person who is not yet a member.
CREATE OR REPLACE FUNCTION csx_accept_invitation(p_hash text)
RETURNS TABLE (project_id uuid, role text, invitation_id uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v record;
  v_user uuid := csx_current_user_id();
BEGIN
  SELECT * INTO v FROM invitations i WHERE i.code_hash = p_hash FOR UPDATE;
  IF NOT FOUND OR v_user IS NULL OR v.used_at IS NOT NULL OR v.revoked_at IS NOT NULL
     OR v.expires_at <= now() OR v.created_by IS NULL
     OR NOT ('owner' = ANY (csx_roles_raw(v.project_id, v.created_by)))
     OR EXISTS (SELECT 1 FROM members m WHERE m.project_id = v.project_id AND m.user_id = v_user)
     OR EXISTS (SELECT 1 FROM organisation_blocked b JOIN projects p USING (organisation_id)
                WHERE p.id = v.project_id AND b.user_id = v_user) THEN
    RETURN;
  END IF;
  INSERT INTO members (project_id, user_id, role) VALUES (v.project_id, v_user, v.role);
  UPDATE invitations SET used_at = now(), used_by = v_user WHERE id = v.id;
  RETURN QUERY SELECT v.project_id, v.role, v.id;
END;
$$;

-- ---- Environments and rules for approvals ------------------------------------------------------
CREATE TABLE account_environments (
  project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  account_hash text NOT NULL CHECK (char_length(account_hash) BETWEEN 16 AND 128),
  environment text NOT NULL CHECK (environment IN
    ('development', 'test', 'staging', 'production')),
  PRIMARY KEY (project_id, account_hash)
);
CREATE TABLE approval_rules (
  project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  environment text NOT NULL CHECK (environment IN
    ('development', 'test', 'staging', 'production')),
  approvals integer NOT NULL DEFAULT 1 CHECK (approvals BETWEEN 1 AND 3),
  roles text[] NOT NULL DEFAULT '{owner,approver}'
    CHECK (roles <@ '{owner,approver}'::text[] AND cardinality(roles) > 0),
  frozen jsonb NOT NULL DEFAULT '[]'::jsonb,
  fresh_scan boolean NOT NULL DEFAULT false,
  version integer NOT NULL DEFAULT 1,
  changed_by uuid NULL REFERENCES users(id) ON DELETE SET NULL,
  PRIMARY KEY (project_id, environment)
);
CREATE TABLE auto_rules (
  project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  environment text NOT NULL CHECK (environment IN ('development', 'test', 'staging')),
  enabled boolean NOT NULL DEFAULT false,
  kinds text[] NOT NULL CHECK (kinds <@ '{tags,description}'::text[] AND cardinality(kinds) > 0),
  daily_limit integer NOT NULL CHECK (daily_limit BETWEEN 1 AND 100),
  version integer NOT NULL DEFAULT 1,
  changed_by uuid NULL REFERENCES users(id) ON DELETE SET NULL,
  PRIMARY KEY (project_id, environment)
);
CREATE TABLE emergency_settings (
  project_id uuid PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
  enabled boolean NOT NULL DEFAULT false
);

ALTER TABLE fixes ADD COLUMN environment text NOT NULL DEFAULT 'production'
  CHECK (environment IN ('development', 'test', 'staging', 'production'));
ALTER TABLE fixes ADD COLUMN account_hash text NULL;
ALTER TABLE fixes ADD COLUMN assigned_to uuid NULL REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE fixes ADD COLUMN changes_by uuid NULL REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE fixes ADD COLUMN changes_comment text NOT NULL DEFAULT ''
  CHECK (char_length(changes_comment) <= 500);
ALTER TABLE fixes ADD COLUMN auto_rule_version integer NULL;
ALTER TABLE fixes ADD COLUMN emergency_by uuid NULL REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE fixes ADD COLUMN emergency_reason text NOT NULL DEFAULT ''
  CHECK (char_length(emergency_reason) <= 500);
ALTER TABLE fixes ADD COLUMN emergency_at timestamptz NULL;
ALTER TABLE fixes ADD COLUMN reviewed_by uuid NULL REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE fixes ADD COLUMN reviewed_at timestamptz NULL;

-- Another person looks at an emergency, also with direct SQL.
ALTER TABLE fixes ADD CONSTRAINT fixes_review_by_another
  CHECK (reviewed_by IS NULL OR reviewed_by IS DISTINCT FROM emergency_by);

CREATE TABLE fix_approvals (
  seq bigserial PRIMARY KEY,
  fix_id uuid NOT NULL REFERENCES fixes(id) ON DELETE CASCADE,
  project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  comment text NOT NULL DEFAULT '' CHECK (char_length(comment) <= 500),
  rule_version integer NOT NULL DEFAULT 0,
  ended boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX fix_approvals_once ON fix_approvals (fix_id, user_id) WHERE NOT ended;
INSERT INTO fix_approvals (fix_id, project_id, user_id, comment, created_at)
  SELECT id, project_id, approver_id, reason, coalesce(decided_at, created_at)
  FROM fixes WHERE state = 'approved' AND approver_id IS NOT NULL;

ALTER TABLE outbox_events DROP CONSTRAINT outbox_events_kind_check;
ALTER TABLE outbox_events ADD CONSTRAINT outbox_events_kind_check CHECK (kind IN
  ('finding.serious', 'guard_rule.broken', 'drift.found', 'fix.waiting', 'fix.approved',
   'fix.rejected', 'fix.emergency'));

-- The second wall for approvals.
CREATE OR REPLACE FUNCTION csx_guard_fix() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_needed integer;
  v_given integer;
BEGIN
  IF pg_trigger_depth() > 1 THEN
    RETURN NEW;  -- a deleted user, run or finding
  END IF;
  IF TG_OP = 'UPDATE' AND (
    (NEW.project_id, NEW.before_hash, NEW.after_hash, NEW.other_hash, NEW.resource,
     NEW.change_kind, NEW.pr_url, NEW.version_hash, NEW.created_at)
    IS DISTINCT FROM
    (OLD.project_id, OLD.before_hash, OLD.after_hash, OLD.other_hash, OLD.resource,
     OLD.change_kind, OLD.pr_url, OLD.version_hash, OLD.created_at)
    OR NEW.check_run_id IS DISTINCT FROM OLD.check_run_id
    OR NEW.created_by IS DISTINCT FROM OLD.created_by
    OR NEW.finding_id IS DISTINCT FROM OLD.finding_id
    OR NEW.environment IS DISTINCT FROM OLD.environment
  ) THEN
    RAISE EXCEPTION 'the content of a fix cannot change';
  END IF;
  IF TG_OP = 'UPDATE' AND NEW.state IS DISTINCT FROM OLD.state
     AND OLD.state NOT IN ('waiting', 'approved') THEN
    RAISE EXCEPTION 'this fix is already decided';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM runs r WHERE r.id = NEW.check_run_id AND r.project_id = NEW.project_id
      AND r.source = 'server_check' AND r.status = 'pass'
      AND r.old_hash = NEW.before_hash AND r.new_hash = NEW.after_hash
  ) AND (TG_OP = 'INSERT' OR (NEW.state = 'approved' AND OLD.state <> 'approved')) THEN
    RAISE EXCEPTION 'a fix needs a server check with a pass of exactly this content';
  END IF;
  IF NEW.finding_id IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM findings f WHERE f.id = NEW.finding_id AND f.project_id = NEW.project_id
  ) THEN
    RAISE EXCEPTION 'the finding belongs to another project';
  END IF;
  IF TG_OP = 'UPDATE' AND NEW.state = 'rejected' AND OLD.state <> 'rejected'
     AND NOT csx_can(NEW.project_id, 'decide') THEN
    RAISE EXCEPTION 'this person cannot decide';
  END IF;
  IF NEW.state = 'approved' AND (TG_OP = 'INSERT' OR OLD.state <> 'approved') THEN
    IF NEW.created_by IS NULL OR NEW.expires_at IS NULL OR NEW.decided_at IS NULL
       OR OLD.state <> 'waiting' THEN
      RAISE EXCEPTION 'this approval is not complete';
    END IF;
    IF NEW.auto_rule_version IS NOT NULL THEN
      IF NEW.approver_id IS NOT NULL OR NOT EXISTS (
        SELECT 1 FROM auto_rules a WHERE a.project_id = NEW.project_id AND a.enabled
          AND a.environment = NEW.environment AND a.version = NEW.auto_rule_version) THEN
        RAISE EXCEPTION 'no rule allows this automatic approval';
      END IF;
      RETURN NEW;
    END IF;
    IF NEW.approver_id IS DISTINCT FROM csx_current_user_id()
       OR NOT csx_can(NEW.project_id, 'decide') THEN
      RAISE EXCEPTION 'this approval is not complete';
    END IF;
    IF NEW.approver_id = NEW.created_by AND csx_member_count(NEW.project_id) > 1 THEN
      RAISE EXCEPTION 'nobody approves their own change';
    END IF;
    IF NEW.emergency_at IS NOT NULL THEN
      IF NOT EXISTS (SELECT 1 FROM emergency_settings e
                     WHERE e.project_id = NEW.project_id AND e.enabled)
         OR char_length(btrim(NEW.emergency_reason)) < 20 THEN
        RAISE EXCEPTION 'the emergency path is not open';
      END IF;
      RETURN NEW;
    END IF;
    SELECT coalesce((SELECT approvals FROM approval_rules r WHERE r.project_id = NEW.project_id
      AND r.environment = NEW.environment), 1) INTO v_needed;
    SELECT count(DISTINCT user_id) INTO v_given FROM fix_approvals a
      WHERE a.fix_id = NEW.id AND NOT a.ended
        AND csx_roles_raw(NEW.project_id, a.user_id) && csx_right_roles('decide');
    -- The old way, one approval written straight on the fix, stays for a rule of one.
    IF v_needed > 1 AND v_given < v_needed THEN
      RAISE EXCEPTION 'not enough approvals';
    END IF;
  ELSIF TG_OP = 'UPDATE' AND NEW.state = 'approved' AND
    (NEW.approver_id, NEW.expires_at, NEW.decided_at, NEW.auto_rule_version, NEW.emergency_at)
    IS DISTINCT FROM
    (OLD.approver_id, OLD.expires_at, OLD.decided_at, OLD.auto_rule_version, OLD.emergency_at) THEN
    RAISE EXCEPTION 'an approval cannot change';
  END IF;
  RETURN NEW;
END;
$$;

-- A rule is switched on or off only by a person with that right. Others who upload a scan may
-- write only the last result of a rule.
CREATE OR REPLACE FUNCTION csx_guard_rule_rights() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
  IF session_user <> 'csx_api' OR pg_trigger_depth() > 1 THEN
    RETURN NEW;
  END IF;
  IF TG_OP = 'INSERT' THEN
    IF NEW.state = 'on' AND NOT csx_can(NEW.project_id, 'rules_switch') THEN
      RAISE EXCEPTION 'this person cannot switch a rule on' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;
  IF (NEW.state = 'on') IS DISTINCT FROM (OLD.state = 'on')
     AND NOT csx_can(NEW.project_id, 'rules_switch') THEN
    RAISE EXCEPTION 'this person cannot switch a rule' USING ERRCODE = '42501';
  END IF;
  IF (NEW.words, NEW.template, NEW.params, NEW.policy, NEW.policy_hash, NEW.plain, NEW.severity,
      NEW.state) IS DISTINCT FROM (OLD.words, OLD.template, OLD.params, OLD.policy,
      OLD.policy_hash, OLD.plain, OLD.severity, OLD.state)
     AND NOT csx_can(NEW.project_id, 'rules_write') THEN
    RAISE EXCEPTION 'this person cannot change a rule' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER guard_rules_rights BEFORE INSERT OR UPDATE ON guard_rules
  FOR EACH ROW EXECUTE FUNCTION csx_guard_rule_rights();

-- ---- The rights of the new roles on the old tables ---------------------------------------------
ALTER POLICY runs_api_insert ON runs
  WITH CHECK (csx_can(project_id, 'write_ops') AND source = 'uploaded');
ALTER POLICY jobs_api_insert ON jobs
  WITH CHECK (csx_can(project_id, 'write_ops') AND status = 'queued' AND result IS NULL);
ALTER POLICY jobs_api_update ON jobs USING (csx_can(project_id, 'write_ops'))
  WITH CHECK (csx_can(project_id, 'write_ops') AND status IN ('queued', 'cancelled')
    AND result IS NULL);
ALTER POLICY job_inputs_api_insert ON job_inputs WITH CHECK (csx_can(project_id, 'write_ops'));
ALTER POLICY job_inputs_api_delete ON job_inputs USING (csx_can(project_id, 'write_ops'));
ALTER POLICY audit_api_select ON audit_events USING (csx_can(project_id, 'audit'));
ALTER POLICY snapshots_api_insert ON snapshots WITH CHECK (csx_can(project_id, 'write_ops'));
ALTER POLICY resources_api_insert ON resources WITH CHECK (csx_can(project_id, 'write_ops'));
ALTER POLICY findings_api_insert ON findings WITH CHECK (csx_can(project_id, 'write_ops'));
ALTER POLICY findings_api_update ON findings
  USING (csx_can(project_id, 'write_ops') OR csx_can(project_id, 'triage'))
  WITH CHECK (csx_can(project_id, 'write_ops') OR csx_can(project_id, 'triage'));
ALTER POLICY finding_events_api_insert ON finding_events
  WITH CHECK (csx_can(project_id, 'write_ops') OR csx_can(project_id, 'triage'));
ALTER POLICY suppressions_api_insert ON suppressions
  WITH CHECK (csx_can(project_id, 'triage'));
ALTER POLICY suppressions_api_update ON suppressions
  USING (csx_can(project_id, 'write_ops') OR csx_can(project_id, 'triage'))
  WITH CHECK (csx_can(project_id, 'write_ops') OR csx_can(project_id, 'triage'));
ALTER POLICY guard_rules_api_insert ON guard_rules
  WITH CHECK (csx_can(project_id, 'rules_write'));
ALTER POLICY guard_rules_api_update ON guard_rules
  USING (csx_can(project_id, 'rules_write') OR csx_can(project_id, 'write_ops'))
  WITH CHECK (csx_can(project_id, 'rules_write') OR csx_can(project_id, 'write_ops'));
ALTER POLICY guard_rules_api_delete ON guard_rules USING (csx_can(project_id, 'rules_write')
  AND (state <> 'on' OR csx_can(project_id, 'rules_switch')));
ALTER POLICY fixes_api_insert ON fixes WITH CHECK (csx_can(project_id, 'write_ops')
  AND created_by = csx_current_user_id() AND state = 'waiting'
  AND approver_id IS NULL AND merged_at IS NULL AND trusted_at IS NULL);
ALTER POLICY fixes_api_update ON fixes USING (csx_can(project_id, 'write_ops'))
  WITH CHECK (csx_can(project_id, 'write_ops'));
ALTER POLICY outbox_api_insert ON outbox_events
  WITH CHECK (csx_can(project_id, 'write_ops') AND status = 'waiting' AND attempts = 0);

-- ---- Row level security of the new tables ------------------------------------------------------
ALTER TABLE organisations ENABLE ROW LEVEL SECURITY;
ALTER TABLE organisation_admins ENABLE ROW LEVEL SECURITY;
ALTER TABLE organisation_blocked ENABLE ROW LEVEL SECURITY;
ALTER TABLE teams ENABLE ROW LEVEL SECURITY;
ALTER TABLE team_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE team_projects ENABLE ROW LEVEL SECURITY;
ALTER TABLE team_groups ENABLE ROW LEVEL SECURITY;
ALTER TABLE invitations ENABLE ROW LEVEL SECURITY;
ALTER TABLE account_environments ENABLE ROW LEVEL SECURITY;
ALTER TABLE approval_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE auto_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE emergency_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE fix_approvals ENABLE ROW LEVEL SECURITY;

CREATE POLICY organisations_select ON organisations FOR SELECT TO csx_api
  USING (csx_org_visible(id));
CREATE POLICY organisations_update ON organisations FOR UPDATE TO csx_api
  USING (csx_org_admin(id)) WITH CHECK (csx_org_admin(id));
CREATE POLICY organisation_admins_select ON organisation_admins FOR SELECT TO csx_api
  USING (csx_org_visible(organisation_id));
CREATE POLICY organisation_blocked_all ON organisation_blocked FOR ALL TO csx_api
  USING (csx_org_admin(organisation_id)) WITH CHECK (csx_org_admin(organisation_id));
CREATE POLICY teams_select ON teams FOR SELECT TO csx_api USING (csx_org_visible(organisation_id));
CREATE POLICY teams_write ON teams FOR ALL TO csx_api
  USING (csx_org_admin(organisation_id)) WITH CHECK (csx_org_admin(organisation_id));
CREATE POLICY team_members_select ON team_members FOR SELECT TO csx_api
  USING (csx_org_visible(csx_team_org(team_id)));
CREATE POLICY team_members_write ON team_members FOR ALL TO csx_api
  USING (csx_org_admin(csx_team_org(team_id)))
  WITH CHECK (csx_org_admin(csx_team_org(team_id)));
CREATE POLICY team_projects_select ON team_projects FOR SELECT TO csx_api
  USING (csx_is_member(project_id) OR csx_org_admin(csx_team_org(team_id)));
CREATE POLICY team_projects_insert ON team_projects FOR INSERT TO csx_api
  WITH CHECK (csx_can(project_id, 'admin'));
CREATE POLICY team_projects_update ON team_projects FOR UPDATE TO csx_api
  USING (csx_can(project_id, 'admin')) WITH CHECK (csx_can(project_id, 'admin'));
CREATE POLICY team_projects_delete ON team_projects FOR DELETE TO csx_api
  USING (csx_can(project_id, 'admin'));
CREATE POLICY team_groups_all ON team_groups FOR ALL TO csx_api
  USING (csx_org_admin(csx_team_org(team_id)))
  WITH CHECK (csx_org_admin(csx_team_org(team_id)));
CREATE POLICY invitations_all ON invitations FOR ALL TO csx_api
  USING (csx_can(project_id, 'admin')) WITH CHECK (csx_can(project_id, 'admin'));
CREATE POLICY account_environments_select ON account_environments FOR SELECT TO csx_api
  USING (csx_is_member(project_id));
CREATE POLICY account_environments_write ON account_environments FOR ALL TO csx_api
  USING (csx_can(project_id, 'admin')) WITH CHECK (csx_can(project_id, 'admin'));
CREATE POLICY approval_rules_select ON approval_rules FOR SELECT TO csx_api
  USING (csx_is_member(project_id));
CREATE POLICY approval_rules_write ON approval_rules FOR ALL TO csx_api
  USING (csx_can(project_id, 'admin')) WITH CHECK (csx_can(project_id, 'admin'));
CREATE POLICY auto_rules_select ON auto_rules FOR SELECT TO csx_api
  USING (csx_is_member(project_id));
CREATE POLICY auto_rules_write ON auto_rules FOR ALL TO csx_api
  USING (csx_can(project_id, 'admin')) WITH CHECK (csx_can(project_id, 'admin'));
CREATE POLICY emergency_settings_select ON emergency_settings FOR SELECT TO csx_api
  USING (csx_is_member(project_id));
CREATE POLICY emergency_settings_write ON emergency_settings FOR ALL TO csx_api
  USING (csx_can(project_id, 'admin')) WITH CHECK (csx_can(project_id, 'admin'));
CREATE POLICY fix_approvals_select ON fix_approvals FOR SELECT TO csx_api
  USING (csx_is_member(project_id));
CREATE POLICY fix_approvals_insert ON fix_approvals FOR INSERT TO csx_api
  WITH CHECK (csx_can(project_id, 'decide') AND user_id = csx_current_user_id()
    AND EXISTS (SELECT 1 FROM fixes f WHERE f.id = fix_id
                AND f.project_id = fix_approvals.project_id AND f.state = 'waiting'));
-- Approvals are only ever ended, never taken back or changed.
CREATE POLICY fix_approvals_update ON fix_approvals FOR UPDATE TO csx_api
  USING (csx_can(project_id, 'write_ops') OR csx_can(project_id, 'admin'))
  WITH CHECK (ended);

GRANT SELECT, UPDATE ON organisations TO csx_api;
GRANT SELECT ON organisation_admins TO csx_api;
GRANT SELECT, INSERT, DELETE ON organisation_blocked, team_members, team_groups TO csx_api;
GRANT SELECT, INSERT, UPDATE, DELETE ON teams, team_projects TO csx_api;
GRANT SELECT, INSERT, UPDATE ON invitations TO csx_api;
GRANT SELECT, INSERT, UPDATE, DELETE ON account_environments, approval_rules, auto_rules,
  emergency_settings TO csx_api;
GRANT SELECT, INSERT ON fix_approvals TO csx_api;
GRANT UPDATE (ended) ON fix_approvals TO csx_api;
GRANT USAGE ON SEQUENCE fix_approvals_seq_seq TO csx_api;

REVOKE EXECUTE ON FUNCTION csx_roles_raw(uuid, uuid), csx_roles_of(uuid, uuid), csx_can(uuid, text),
  csx_member_count(uuid), csx_org_admin(uuid), csx_org_visible(uuid), csx_team_org(uuid),
  csx_create_organisation(text), csx_person_kind(uuid), csx_signed_out_at(uuid),
  csx_sign_out_everywhere(), csx_sign_in_with(text, text, text), csx_sync_groups(text, text[]),
  csx_create_automation(uuid, text, text, timestamptz), csx_automation_tokens(uuid),
  csx_end_automation(uuid, uuid), csx_accept_invitation(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION csx_roles_of(uuid, uuid), csx_can(uuid, text),
  csx_member_count(uuid), csx_org_admin(uuid), csx_org_visible(uuid), csx_team_org(uuid),
  csx_create_organisation(text), csx_person_kind(uuid), csx_signed_out_at(uuid),
  csx_sign_out_everywhere(), csx_sign_in_with(text, text, text), csx_sync_groups(text, text[]),
  csx_create_automation(uuid, text, text, timestamptz), csx_automation_tokens(uuid),
  csx_end_automation(uuid, uuid), csx_accept_invitation(text) TO csx_api;
"""

DOWN_SQL = """
DROP TRIGGER guard_rules_rights ON guard_rules;
DROP FUNCTION csx_guard_rule_rights();

ALTER POLICY runs_api_insert ON runs
  WITH CHECK (csx_has_role(project_id, '{owner,approver}') AND source = 'uploaded');
ALTER POLICY jobs_api_insert ON jobs WITH CHECK (
  csx_has_role(project_id, '{owner,approver}') AND status = 'queued' AND result IS NULL);
ALTER POLICY jobs_api_update ON jobs USING (csx_has_role(project_id, '{owner,approver}'))
  WITH CHECK (csx_has_role(project_id, '{owner,approver}')
    AND status IN ('queued', 'cancelled') AND result IS NULL);
ALTER POLICY job_inputs_api_insert ON job_inputs
  WITH CHECK (csx_has_role(project_id, '{owner,approver}'));
ALTER POLICY job_inputs_api_delete ON job_inputs
  USING (csx_has_role(project_id, '{owner,approver}'));
ALTER POLICY audit_api_select ON audit_events
  USING (csx_has_role(project_id, '{owner,approver}'));
ALTER POLICY snapshots_api_insert ON snapshots
  WITH CHECK (csx_has_role(project_id, '{owner,approver}'));
ALTER POLICY resources_api_insert ON resources
  WITH CHECK (csx_has_role(project_id, '{owner,approver}'));
ALTER POLICY findings_api_insert ON findings
  WITH CHECK (csx_has_role(project_id, '{owner,approver}'));
ALTER POLICY findings_api_update ON findings USING (csx_has_role(project_id, '{owner,approver}'))
  WITH CHECK (csx_has_role(project_id, '{owner,approver}'));
ALTER POLICY finding_events_api_insert ON finding_events
  WITH CHECK (csx_has_role(project_id, '{owner,approver}'));
ALTER POLICY suppressions_api_insert ON suppressions
  WITH CHECK (csx_has_role(project_id, '{owner,approver}'));
ALTER POLICY suppressions_api_update ON suppressions
  USING (csx_has_role(project_id, '{owner,approver}'))
  WITH CHECK (csx_has_role(project_id, '{owner,approver}'));
ALTER POLICY guard_rules_api_insert ON guard_rules
  WITH CHECK (csx_has_role(project_id, '{owner,approver}'));
ALTER POLICY guard_rules_api_update ON guard_rules
  USING (csx_has_role(project_id, '{owner,approver}'))
  WITH CHECK (csx_has_role(project_id, '{owner,approver}'));
ALTER POLICY guard_rules_api_delete ON guard_rules
  USING (csx_has_role(project_id, '{owner,approver}'));
ALTER POLICY fixes_api_insert ON fixes WITH CHECK (csx_has_role(project_id, '{owner,approver}')
  AND created_by = csx_current_user_id() AND state = 'waiting'
  AND approver_id IS NULL AND merged_at IS NULL AND trusted_at IS NULL);
ALTER POLICY fixes_api_update ON fixes USING (csx_has_role(project_id, '{owner,approver}'))
  WITH CHECK (csx_has_role(project_id, '{owner,approver}'));
ALTER POLICY outbox_api_insert ON outbox_events WITH CHECK (
  csx_has_role(project_id, '{owner,approver}') AND status = 'waiting' AND attempts = 0);

CREATE OR REPLACE FUNCTION csx_guard_fix() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_members integer;
BEGIN
  IF pg_trigger_depth() > 1 THEN RETURN NEW; END IF;
  IF TG_OP = 'UPDATE' AND (
    (NEW.project_id, NEW.before_hash, NEW.after_hash, NEW.other_hash, NEW.resource,
     NEW.change_kind, NEW.pr_url, NEW.version_hash, NEW.created_at)
    IS DISTINCT FROM
    (OLD.project_id, OLD.before_hash, OLD.after_hash, OLD.other_hash, OLD.resource,
     OLD.change_kind, OLD.pr_url, OLD.version_hash, OLD.created_at)
    OR NEW.check_run_id IS DISTINCT FROM OLD.check_run_id
    OR NEW.created_by IS DISTINCT FROM OLD.created_by
    OR NEW.finding_id IS DISTINCT FROM OLD.finding_id
  ) THEN
    RAISE EXCEPTION 'the content of a fix cannot change';
  END IF;
  IF TG_OP = 'UPDATE' AND NEW.state IS DISTINCT FROM OLD.state
     AND OLD.state NOT IN ('waiting', 'approved') THEN
    RAISE EXCEPTION 'this fix is already decided';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM runs r WHERE r.id = NEW.check_run_id AND r.project_id = NEW.project_id
      AND r.source = 'server_check' AND r.status = 'pass'
      AND r.old_hash = NEW.before_hash AND r.new_hash = NEW.after_hash
  ) AND (TG_OP = 'INSERT' OR (NEW.state = 'approved' AND OLD.state <> 'approved')) THEN
    RAISE EXCEPTION 'a fix needs a server check with a pass of exactly this content';
  END IF;
  IF NEW.finding_id IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM findings f WHERE f.id = NEW.finding_id AND f.project_id = NEW.project_id
  ) THEN
    RAISE EXCEPTION 'the finding belongs to another project';
  END IF;
  IF NEW.state = 'approved' AND (TG_OP = 'INSERT' OR OLD.state <> 'approved') THEN
    SELECT count(*) INTO v_members FROM members WHERE project_id = NEW.project_id;
    IF NEW.approver_id IS DISTINCT FROM csx_current_user_id() OR NEW.created_by IS NULL
       OR NEW.expires_at IS NULL OR NEW.decided_at IS NULL OR OLD.state <> 'waiting' THEN
      RAISE EXCEPTION 'this approval is not complete';
    END IF;
    IF NEW.approver_id = NEW.created_by AND v_members > 1 THEN
      RAISE EXCEPTION 'nobody approves their own change';
    END IF;
  ELSIF TG_OP = 'UPDATE' AND NEW.state = 'approved' AND
    (NEW.approver_id, NEW.expires_at, NEW.decided_at)
    IS DISTINCT FROM (OLD.approver_id, OLD.expires_at, OLD.decided_at) THEN
    RAISE EXCEPTION 'an approval cannot change';
  END IF;
  RETURN NEW;
END;
$$;

DROP TABLE fix_approvals;
DELETE FROM outbox_events WHERE kind = 'fix.emergency';
ALTER TABLE outbox_events DROP CONSTRAINT outbox_events_kind_check;
ALTER TABLE outbox_events ADD CONSTRAINT outbox_events_kind_check CHECK (kind IN
  ('finding.serious', 'guard_rule.broken', 'drift.found', 'fix.waiting', 'fix.approved',
   'fix.rejected'));
ALTER TABLE fixes DROP COLUMN environment, DROP COLUMN account_hash, DROP COLUMN assigned_to,
  DROP COLUMN changes_by, DROP COLUMN changes_comment, DROP COLUMN auto_rule_version,
  DROP COLUMN emergency_by, DROP COLUMN emergency_reason, DROP COLUMN emergency_at,
  DROP COLUMN reviewed_by, DROP COLUMN reviewed_at;
DROP TABLE emergency_settings;
DROP TABLE auto_rules;
DROP TABLE approval_rules;
DROP TABLE account_environments;
DROP TABLE invitations;
DROP FUNCTION csx_accept_invitation(text);
DROP FUNCTION csx_hand_over_organisations();
DROP FUNCTION csx_block_leaves_no_owner(uuid, uuid);
DROP FUNCTION csx_end_automation(uuid, uuid);
DROP FUNCTION csx_automation_tokens(uuid);
DROP FUNCTION csx_create_automation(uuid, text, text, timestamptz);
DROP FUNCTION csx_sync_groups(text, text[]);
DROP FUNCTION csx_sign_in_with(text, text, text);
DROP FUNCTION csx_sign_out_everywhere();
DROP FUNCTION csx_signed_out_at(uuid);
DROP FUNCTION csx_person_kind(uuid);
DROP FUNCTION csx_create_organisation(text);

CREATE OR REPLACE FUNCTION csx_is_member(p_project_id uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT EXISTS (SELECT 1 FROM members
    WHERE project_id = p_project_id AND user_id = csx_current_user_id());
$$;
CREATE OR REPLACE FUNCTION csx_has_role(p_project_id uuid, p_roles text[]) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT EXISTS (SELECT 1 FROM members
    WHERE project_id = p_project_id AND user_id = csx_current_user_id() AND role = ANY (p_roles));
$$;
CREATE OR REPLACE FUNCTION csx_shares_project(p_user_id uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT EXISTS (SELECT 1 FROM members mine JOIN members other USING (project_id)
    WHERE mine.user_id = csx_current_user_id() AND other.user_id = p_user_id);
$$;
DROP TRIGGER projects_organisation ON projects;
DROP FUNCTION csx_project_organisation();
ALTER TABLE projects DROP COLUMN organisation_id;
DROP TABLE team_groups;
DROP TABLE team_projects;
DROP TABLE team_members;
DROP TABLE teams;
DROP FUNCTION csx_team_project();
DROP TABLE organisation_blocked;
DROP TABLE organisation_admins;
DROP TABLE organisations;
DROP FUNCTION csx_org_visible(uuid);
DROP FUNCTION csx_org_admin(uuid);
DROP FUNCTION csx_team_org(uuid);
DROP FUNCTION csx_member_count(uuid);
DROP FUNCTION csx_can(uuid, text);
DROP FUNCTION csx_right_roles(text);
DROP FUNCTION csx_roles_of(uuid, uuid);
DROP FUNCTION csx_roles_raw(uuid, uuid);
-- The old roles only: a person with a new role keeps reading.
UPDATE members SET role = 'viewer' WHERE role NOT IN ('owner', 'approver', 'viewer');
ALTER TABLE members DROP CONSTRAINT members_role_check;
ALTER TABLE members ADD CONSTRAINT members_role_check
  CHECK (role IN ('owner', 'approver', 'viewer'));
ALTER TABLE users DROP COLUMN signed_out_at;
"""


def upgrade() -> None:
    op.get_bind().exec_driver_sql(UP_SQL)


def downgrade() -> None:
    op.get_bind().exec_driver_sql(DOWN_SQL)
