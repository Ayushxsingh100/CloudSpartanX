"""Phase 12: fixes with approvals, hashes of server checks, and messages that wait for sending."""

from __future__ import annotations

from alembic import op

revision = "0005_fixes_and_outbox"
down_revision = "0004_guard_rules"
branch_labels = None
depends_on = None

UP_SQL = """
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'csx_sender') THEN
    CREATE ROLE csx_sender NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;
END
$$;

-- What exactly did a server check see? Only the worker can say that.
ALTER TABLE runs ADD COLUMN job_id uuid NULL;
ALTER TABLE runs ADD COLUMN old_hash text NULL CHECK (char_length(old_hash) = 64);
ALTER TABLE runs ADD COLUMN new_hash text NULL CHECK (char_length(new_hash) = 64);
ALTER TABLE runs ADD CONSTRAINT runs_hashes_check
  CHECK (source = 'server_check' OR (job_id IS NULL AND old_hash IS NULL AND new_hash IS NULL));
CREATE UNIQUE INDEX runs_job_idx ON runs (job_id) WHERE job_id IS NOT NULL;

-- A fix holds hashes and links, and no Terraform code.
CREATE TABLE fixes (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  before_hash text NOT NULL CHECK (char_length(before_hash) = 64),
  after_hash text NOT NULL CHECK (char_length(after_hash) = 64),
  other_hash text NOT NULL DEFAULT '' CHECK (char_length(other_hash) IN (0, 64)),
  resource text NOT NULL CHECK (char_length(resource) BETWEEN 1 AND 300),
  change_kind text NOT NULL CHECK (char_length(change_kind) BETWEEN 1 AND 64),
  pr_url text NOT NULL DEFAULT '' CHECK (char_length(pr_url) <= 300),
  check_run_id uuid NULL REFERENCES runs(id) ON DELETE SET NULL,
  finding_id uuid NULL REFERENCES findings(id) ON DELETE SET NULL,
  version_hash text NOT NULL CHECK (char_length(version_hash) = 64),
  state text NOT NULL DEFAULT 'waiting'
    CHECK (state IN ('waiting', 'approved', 'rejected', 'expired', 'replaced')),
  created_by uuid NULL REFERENCES users(id) ON DELETE SET NULL,
  approver_id uuid NULL REFERENCES users(id) ON DELETE SET NULL,
  reason text NOT NULL DEFAULT '' CHECK (char_length(reason) <= 500),
  note text NOT NULL DEFAULT '',
  self_approved boolean NOT NULL DEFAULT false,
  decided_at timestamptz NULL,
  expires_at timestamptz NULL,
  merged_at timestamptz NULL,
  trusted_at timestamptz NULL,
  trust_note text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX fixes_project_created_idx ON fixes (project_id, created_at DESC, id DESC);

ALTER TABLE fixes ENABLE ROW LEVEL SECURITY;
CREATE POLICY fixes_api_select ON fixes FOR SELECT TO csx_api USING (csx_is_member(project_id));
CREATE POLICY fixes_api_insert ON fixes FOR INSERT TO csx_api
  WITH CHECK (csx_has_role(project_id, '{owner,approver}')
    AND created_by = csx_current_user_id() AND state = 'waiting'
    AND approver_id IS NULL AND merged_at IS NULL AND trusted_at IS NULL);
CREATE POLICY fixes_api_update ON fixes FOR UPDATE TO csx_api
  USING (csx_has_role(project_id, '{owner,approver}'))
  WITH CHECK (csx_has_role(project_id, '{owner,approver}'));
GRANT SELECT, INSERT, UPDATE ON fixes TO csx_api;

-- The second wall: the rules of an approval also hold when the API has a mistake.
CREATE OR REPLACE FUNCTION csx_guard_fix() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_members integer;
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
CREATE TRIGGER fixes_guard BEFORE INSERT OR UPDATE ON fixes
  FOR EACH ROW EXECUTE FUNCTION csx_guard_fix();

-- Messages for the webhook. A separate process sends them, and it is off by default.
CREATE TABLE outbox_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  kind text NOT NULL CHECK (kind IN ('finding.serious', 'guard_rule.broken', 'drift.found',
                                     'fix.waiting', 'fix.approved', 'fix.rejected')),
  payload jsonb NOT NULL,
  names jsonb NOT NULL DEFAULT '[]'::jsonb,
  status text NOT NULL DEFAULT 'waiting' CHECK (status IN ('waiting', 'sent', 'failed')),
  attempts integer NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 5),
  next_try_at timestamptz NOT NULL DEFAULT now(),
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX outbox_waiting_idx ON outbox_events (next_try_at) WHERE status = 'waiting';
ALTER TABLE outbox_events ENABLE ROW LEVEL SECURITY;
CREATE POLICY outbox_api_insert ON outbox_events FOR INSERT TO csx_api
  WITH CHECK (csx_has_role(project_id, '{owner,approver}')
    AND status = 'waiting' AND attempts = 0);
CREATE POLICY outbox_worker_select ON outbox_events FOR SELECT TO csx_worker USING (true);
CREATE POLICY outbox_worker_delete ON outbox_events FOR DELETE TO csx_worker
  USING (created_at < now() - interval '7 days');
CREATE POLICY outbox_sender_select ON outbox_events FOR SELECT TO csx_sender USING (true);
CREATE POLICY outbox_sender_update ON outbox_events FOR UPDATE TO csx_sender
  USING (true) WITH CHECK (true);
GRANT USAGE ON SCHEMA public TO csx_sender;
GRANT INSERT ON outbox_events TO csx_api;
GRANT SELECT (created_at), DELETE ON outbox_events TO csx_worker;
GRANT SELECT, UPDATE (status, attempts, next_try_at) ON outbox_events TO csx_sender;
"""

DOWN_SQL = """
DROP TABLE outbox_events;
DROP TABLE fixes;
DROP FUNCTION csx_guard_fix();
DROP INDEX runs_job_idx;
ALTER TABLE runs DROP CONSTRAINT runs_hashes_check;
ALTER TABLE runs DROP COLUMN job_id, DROP COLUMN old_hash, DROP COLUMN new_hash;
REVOKE USAGE ON SCHEMA public FROM csx_sender;
"""


def upgrade() -> None:
    op.get_bind().exec_driver_sql(UP_SQL)


def downgrade() -> None:
    op.get_bind().exec_driver_sql(DOWN_SQL)
