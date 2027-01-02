"""An approval ends when its approver loses the right to decide (second day, A-08).

The person who takes a role away, by a team or an organisation, may have no role in the project,
so the database does this itself. It only ever ends approvals of people who really lack the right.

Revision ID: 0017_lost_approvals
Revises: 0016_changes_time
"""

from alembic import op

revision = "0017_lost_approvals"
down_revision = "0016_changes_time"
branch_labels = None
depends_on = None

UP_SQL = """
CREATE FUNCTION csx_end_lost_approvals(p_user uuid) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
  UPDATE fixes SET state = 'expired', note = 'the approver has no such role any more'
  WHERE approver_id = p_user AND state = 'approved'
    AND NOT (csx_roles_raw(project_id, p_user) && csx_right_roles('decide'));
$$;
-- Only the ids, to take the locks in one order before a role is taken away.
CREATE FUNCTION csx_org_project_ids(p_organisation_id uuid) RETURNS SETOF uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT id FROM projects
  WHERE organisation_id = p_organisation_id AND csx_org_visible(p_organisation_id)
  ORDER BY id;
$$;
REVOKE EXECUTE ON FUNCTION csx_end_lost_approvals(uuid), csx_org_project_ids(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION csx_end_lost_approvals(uuid), csx_org_project_ids(uuid) TO csx_api;
"""

DOWN_SQL = """
DROP FUNCTION csx_org_project_ids(uuid);
DROP FUNCTION csx_end_lost_approvals(uuid);
"""


def upgrade() -> None:
    op.execute(UP_SQL)


def downgrade() -> None:
    op.execute(DOWN_SQL)
