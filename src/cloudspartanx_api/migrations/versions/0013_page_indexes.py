"""Indexes in the order of the pages of resources and findings (Phase 27).

Row level security calls a function for each row it looks at. Without an index in the order of a
page, every row of a project was checked and sorted to give 50 of them.

Revision ID: 0013_page_indexes
Revises: 0012_lost_workers
"""

from alembic import op

revision = "0013_page_indexes"
down_revision = "0012_lost_workers"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        "CREATE INDEX resources_page_idx ON resources (project_id, created_at DESC, id DESC)"
    )
    op.execute(
        "CREATE INDEX findings_page_idx ON findings "
        "(project_id, risk_score DESC, last_seen_at DESC, id DESC)"
    )


def downgrade() -> None:
    op.execute("DROP INDEX findings_page_idx")
    op.execute("DROP INDEX resources_page_idx")
