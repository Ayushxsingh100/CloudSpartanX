"""Who shares a project with me: look at my own projects only (second day, A-11).

The rule that hides other people asked, for each person, about every project there is. With some
hundred people and projects one list of names took more than a minute. A person can share only a
project in which they have a role themselves, so only those are looked at. The answer is the same.

Revision ID: 0019_who_shares
Revises: 0018_ticket_tries
"""

from alembic import op

revision = "0019_who_shares"
down_revision = "0018_ticket_tries"
branch_labels = None
depends_on = None

# Who runs an organisation also sees the people of its teams and the people blocked from it.
_ADMIN = """
  OR EXISTS (
    SELECT 1 FROM organisation_admins a WHERE a.user_id = csx_current_user_id() AND (
      EXISTS (SELECT 1 FROM organisation_blocked b
              WHERE b.organisation_id = a.organisation_id AND b.user_id = p_user_id)
      OR EXISTS (SELECT 1 FROM teams t JOIN team_members tm ON tm.team_id = t.id
                 WHERE t.organisation_id = a.organisation_id AND tm.user_id = p_user_id)));
"""

_HEAD = """
CREATE OR REPLACE FUNCTION csx_shares_project(p_user_id uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
"""

UP_SQL = _HEAD + """
  SELECT EXISTS (
    SELECT 1 FROM (
      SELECT project_id FROM members WHERE user_id = csx_current_user_id()
      UNION
      SELECT tp.project_id FROM team_projects tp JOIN team_members tm USING (team_id)
        WHERE tm.user_id = csx_current_user_id()
    ) mine
    WHERE cardinality(csx_roles_raw(mine.project_id, csx_current_user_id())) > 0
      AND cardinality(csx_roles_raw(mine.project_id, p_user_id)) > 0)
""" + _ADMIN + "$$;"

DOWN_SQL = _HEAD + """
  SELECT EXISTS (SELECT 1 FROM projects p WHERE csx_is_member(p.id)
    AND cardinality(csx_roles_raw(p.id, p_user_id)) > 0)
""" + _ADMIN + "$$;"


def upgrade() -> None:
    op.execute(UP_SQL)


def downgrade() -> None:
    op.execute(DOWN_SQL)
