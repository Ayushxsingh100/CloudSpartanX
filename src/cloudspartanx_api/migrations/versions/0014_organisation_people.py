"""The people of an organisation: who manages it, and leaving (second day, A-01).

An organisation keeps at least one administrator. The lock and the count are in the database, so
two requests at the same moment cannot take away the last two.

Revision ID: 0014_organisation_people
Revises: 0013_page_indexes
"""

from alembic import op

revision = "0014_organisation_people"
down_revision = "0013_page_indexes"
branch_labels = None
depends_on = None

UP_SQL = """
-- The people who manage an organisation, are in one of its teams, or are switched off.
CREATE FUNCTION csx_org_people(p_org uuid)
RETURNS TABLE (user_id uuid, display_name text, administrator boolean, off boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT u.id, u.display_name,
    EXISTS (SELECT 1 FROM organisation_admins a
            WHERE a.organisation_id = p_org AND a.user_id = u.id),
    EXISTS (SELECT 1 FROM organisation_blocked b
            WHERE b.organisation_id = p_org AND b.user_id = u.id)
  FROM users u
  WHERE csx_org_admin(p_org) AND u.id IN (
    SELECT a.user_id FROM organisation_admins a WHERE a.organisation_id = p_org
    UNION SELECT tm.user_id FROM team_members tm JOIN teams t ON t.id = tm.team_id
      WHERE t.organisation_id = p_org
    UNION SELECT b.user_id FROM organisation_blocked b WHERE b.organisation_id = p_org)
  ORDER BY u.display_name, u.id;
$$;

-- 'ok', or 'last' when nobody else would manage the organisation.
CREATE FUNCTION csx_org_set_admin(p_org uuid, p_user uuid, p_on boolean) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended('org-admins:' || p_org::text, 0));
  IF NOT csx_org_admin(p_org) THEN
    RAISE EXCEPTION 'not an administrator of this organisation' USING ERRCODE = '42501';
  END IF;
  IF p_on THEN
    INSERT INTO organisation_admins VALUES (p_org, p_user) ON CONFLICT DO NOTHING;
    RETURN 'ok';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM organisation_admins
                 WHERE organisation_id = p_org AND user_id <> p_user) THEN
    RETURN 'last';
  END IF;
  DELETE FROM organisation_admins WHERE organisation_id = p_org AND user_id = p_user;
  RETURN 'ok';
END;
$$;

-- Take a person out of the management and out of all teams. A person may always do this to
-- themself (leaving). 'ok', 'last', or 'not_in' when there was nothing to take away.
CREATE FUNCTION csx_org_take_out(p_org uuid, p_user uuid) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_admin integer;
  v_teams integer;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended('org-admins:' || p_org::text, 0));
  IF p_user IS DISTINCT FROM csx_current_user_id() AND NOT csx_org_admin(p_org) THEN
    RAISE EXCEPTION 'not an administrator of this organisation' USING ERRCODE = '42501';
  END IF;
  IF EXISTS (SELECT 1 FROM organisation_admins WHERE organisation_id = p_org AND user_id = p_user)
     AND NOT EXISTS (SELECT 1 FROM organisation_admins
                     WHERE organisation_id = p_org AND user_id <> p_user) THEN
    RETURN 'last';
  END IF;
  DELETE FROM organisation_admins WHERE organisation_id = p_org AND user_id = p_user;
  GET DIAGNOSTICS v_admin = ROW_COUNT;
  DELETE FROM team_members tm USING teams t
    WHERE t.id = tm.team_id AND t.organisation_id = p_org AND tm.user_id = p_user;
  GET DIAGNOSTICS v_teams = ROW_COUNT;
  RETURN CASE WHEN v_admin + v_teams = 0 THEN 'not_in' ELSE 'ok' END;
END;
$$;

-- Leave a project: only the own membership. 'ok', 'last' or 'not_direct'.
CREATE FUNCTION csx_leave_project(p_project uuid) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_user uuid := csx_current_user_id();
  v_role text;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended('members:' || p_project::text, 0));
  SELECT role INTO v_role FROM members WHERE project_id = p_project AND user_id = v_user;
  IF v_role IS NULL OR v_role = 'automation' THEN
    RETURN 'not_direct';
  END IF;
  IF v_role = 'owner' AND NOT EXISTS (SELECT 1 FROM members
      WHERE project_id = p_project AND role = 'owner' AND user_id <> v_user) THEN
    RETURN 'last';
  END IF;
  DELETE FROM members WHERE project_id = p_project AND user_id = v_user;
  RETURN 'ok';
END;
$$;

REVOKE EXECUTE ON FUNCTION csx_org_people(uuid), csx_org_set_admin(uuid, uuid, boolean),
  csx_org_take_out(uuid, uuid), csx_leave_project(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION csx_org_people(uuid), csx_org_set_admin(uuid, uuid, boolean),
  csx_org_take_out(uuid, uuid), csx_leave_project(uuid) TO csx_api;
"""

DOWN_SQL = """
DROP FUNCTION csx_org_people(uuid);
DROP FUNCTION csx_org_set_admin(uuid, uuid, boolean);
DROP FUNCTION csx_org_take_out(uuid, uuid);
DROP FUNCTION csx_leave_project(uuid);
"""


def upgrade() -> None:
    op.execute(UP_SQL)


def downgrade() -> None:
    op.execute(DOWN_SQL)
