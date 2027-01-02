"""A project keeps an Administrator who can act (second day, G-10).

An owner who is switched off in the organisation has no rights. So the last other owner may not
leave, be removed, take a lower role or delete the account.

Revision ID: 0022_owner_stays
Revises: 0021_snapshot_cloud
"""

from alembic import op

revision = "0022_owner_stays"
down_revision = "0021_snapshot_cloud"
branch_labels = None
depends_on = None

_LEAVE = """
CREATE OR REPLACE FUNCTION csx_leave_project(p_project uuid) RETURNS text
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
  IF v_role = 'owner' AND {nobody_else} THEN
    RETURN 'last';
  END IF;
  DELETE FROM members WHERE project_id = p_project AND user_id = v_user;
  RETURN 'ok';
END;
$$;
"""

UP_SQL = """
-- Is there an owner besides this person who is not switched off? Only members may ask.
CREATE FUNCTION csx_owner_stays(p_project uuid, p_user uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT csx_is_member(p_project) AND EXISTS (
    SELECT 1 FROM members m JOIN projects p ON p.id = m.project_id
    WHERE m.project_id = p_project AND m.role = 'owner' AND m.user_id <> p_user
      AND NOT EXISTS (SELECT 1 FROM organisation_blocked b
                      WHERE b.organisation_id = p.organisation_id AND b.user_id = m.user_id));
$$;
REVOKE EXECUTE ON FUNCTION csx_owner_stays(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION csx_owner_stays(uuid, uuid) TO csx_api;
""" + _LEAVE.format(nobody_else="NOT csx_owner_stays(p_project, v_user)")

DOWN_SQL = (
    _LEAVE.format(nobody_else="""NOT EXISTS (SELECT 1 FROM members
      WHERE project_id = p_project AND role = 'owner' AND user_id <> v_user)""")
    + "DROP FUNCTION csx_owner_stays(uuid, uuid);"
)


def upgrade() -> None:
    op.execute(UP_SQL)


def downgrade() -> None:
    op.execute(DOWN_SQL)
