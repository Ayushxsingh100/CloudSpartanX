"""Initial CloudSpartanX API schema, runtime roles, RLS policies, and audit trigger.

Plain SQL migration — runs cleanly up, down, and up again.
"""

from __future__ import annotations

from alembic import op

revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None

UP_SQL = """
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- Runtime roles (no superuser, no bypassrls, own nothing)
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'csx_api') THEN
    CREATE ROLE csx_api NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'csx_worker') THEN
    CREATE ROLE csx_worker NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;
END
$$;

-- Users: random internal ID, provider ID, display name only (no email)
CREATE TABLE users (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  provider text NOT NULL DEFAULT 'local',
  provider_subject text NOT NULL,
  display_name text NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 120),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (provider, provider_subject)
);

-- Projects
CREATE TABLE projects (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 120),
  created_at timestamptz NOT NULL DEFAULT now()
);

-- Project memberships (role per project)
CREATE TABLE members (
  project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role text NOT NULL CHECK (role IN ('owner', 'approver', 'viewer')),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (project_id, user_id)
);

-- API tokens (SHA-256 hash only; max 90 days)
CREATE TABLE api_tokens (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash text NOT NULL UNIQUE CHECK (char_length(token_hash) = 64),
  label text NOT NULL CHECK (char_length(label) BETWEEN 1 AND 120),
  project_id uuid NULL REFERENCES projects(id) ON DELETE CASCADE,
  read_only boolean NOT NULL DEFAULT false,
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

-- Runs (uploaded claims or server check results)
CREATE TABLE runs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  source text NOT NULL CHECK (source IN ('uploaded', 'server_check')),
  reported_status text NULL,
  status text NOT NULL CHECK (
    status IN ('trusted', 'waiting_for_second_scan', 'needs_person', 'pass', 'block', 'not_checked')
  ),
  severity text NOT NULL DEFAULT '' CHECK (char_length(severity) <= 32),
  payload jsonb NOT NULL,
  created_by uuid NULL REFERENCES users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX runs_project_created_idx ON runs (project_id, created_at DESC, id DESC);

-- Background jobs (PostgreSQL queue via FOR UPDATE SKIP LOCKED)
CREATE TABLE jobs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  kind text NOT NULL CHECK (kind IN ('check')),
  status text NOT NULL CHECK (status IN ('queued', 'running', 'done', 'failed', 'cancelled')),
  attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0 AND attempts <= 3),
  max_attempts integer NOT NULL DEFAULT 3 CHECK (max_attempts BETWEEN 1 AND 3),
  lease_token uuid NULL,
  lease_expires_at timestamptz NULL,
  result jsonb NULL,
  error text NULL,
  created_by uuid NULL REFERENCES users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX jobs_queue_idx ON jobs (status, lease_expires_at, created_at)
  WHERE status IN ('queued', 'running');
CREATE INDEX jobs_project_created_idx ON jobs (project_id, created_at DESC, id DESC);

-- Ephemeral job inputs (deleted when job ends or after 1 hour)
CREATE TABLE job_inputs (
  job_id uuid PRIMARY KEY REFERENCES jobs(id) ON DELETE CASCADE,
  project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  old_files jsonb NOT NULL,
  new_files jsonb NOT NULL,
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

-- Append-only per-project hash-chained audit events
CREATE TABLE audit_events (
  seq bigserial PRIMARY KEY,
  id uuid NOT NULL DEFAULT gen_random_uuid(),
  project_id uuid NULL,
  actor_id uuid NULL,
  action text NOT NULL CHECK (char_length(action) BETWEEN 1 AND 80),
  target_id text NOT NULL DEFAULT '' CHECK (char_length(target_id) <= 120),
  prev_hash text NOT NULL CHECK (char_length(prev_hash) = 64),
  event_hash text NOT NULL CHECK (char_length(event_hash) = 64),
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_events_project_seq_idx ON audit_events (project_id, seq ASC);

CREATE OR REPLACE FUNCTION forbid_audit_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'audit_events is append-only';
END;
$$;

CREATE TRIGGER audit_events_no_update_delete
  BEFORE UPDATE OR DELETE ON audit_events
  FOR EACH ROW EXECUTE FUNCTION forbid_audit_mutation();

-- Idempotency keys (24-hour expiry)
CREATE TABLE idempotency_keys (
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  idem_key text NOT NULL CHECK (char_length(idem_key) BETWEEN 1 AND 128),
  request_hash text NOT NULL CHECK (char_length(request_hash) = 64),
  status_code integer NOT NULL,
  response_body jsonb NOT NULL,
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (user_id, project_id, idem_key)
);

-- PostgreSQL-backed rate limit buckets
CREATE TABLE rate_limits (
  bucket_key text PRIMARY KEY,
  window_start timestamptz NOT NULL,
  count integer NOT NULL CHECK (count >= 0)
);

-- Helper: current authenticated user UUID from SET LOCAL app.user_id
CREATE OR REPLACE FUNCTION csx_current_user_id() RETURNS uuid LANGUAGE sql STABLE AS $$
  SELECT NULLIF(current_setting('app.user_id', true), '')::uuid;
$$;

-- Helper: membership check avoiding RLS recursion
CREATE OR REPLACE FUNCTION csx_is_member(p_project_id uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT EXISTS (
    SELECT 1 FROM members
    WHERE project_id = p_project_id
      AND user_id = csx_current_user_id()
  );
$$;

-- Enable and force Row Level Security
ALTER TABLE projects ENABLE ROW LEVEL SECURITY;
ALTER TABLE projects FORCE ROW LEVEL SECURITY;
ALTER TABLE members ENABLE ROW LEVEL SECURITY;
ALTER TABLE members FORCE ROW LEVEL SECURITY;
ALTER TABLE runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE runs FORCE ROW LEVEL SECURITY;
ALTER TABLE jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE jobs FORCE ROW LEVEL SECURITY;
ALTER TABLE job_inputs ENABLE ROW LEVEL SECURITY;
ALTER TABLE job_inputs FORCE ROW LEVEL SECURITY;
ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_events FORCE ROW LEVEL SECURITY;

-- Policies for csx_api (strictly scoped to csx_current_user_id())
CREATE POLICY projects_api_select ON projects
  FOR SELECT TO csx_api USING (csx_is_member(id));
CREATE POLICY projects_api_insert ON projects
  FOR INSERT TO csx_api WITH CHECK (csx_current_user_id() IS NOT NULL);
CREATE POLICY projects_api_update ON projects
  FOR UPDATE TO csx_api USING (csx_is_member(id)) WITH CHECK (csx_is_member(id));
CREATE POLICY projects_api_delete ON projects
  FOR DELETE TO csx_api USING (csx_is_member(id));

CREATE POLICY members_api_all ON members
  FOR ALL TO csx_api
  USING (user_id = csx_current_user_id() OR csx_is_member(project_id))
  WITH CHECK (user_id = csx_current_user_id() OR csx_is_member(project_id));

CREATE POLICY runs_api_all ON runs
  FOR ALL TO csx_api
  USING (csx_is_member(project_id))
  WITH CHECK (csx_is_member(project_id));

CREATE POLICY jobs_api_all ON jobs
  FOR ALL TO csx_api
  USING (csx_is_member(project_id))
  WITH CHECK (csx_is_member(project_id));

CREATE POLICY job_inputs_api_select ON job_inputs
  FOR SELECT TO csx_api USING (csx_is_member(project_id));
CREATE POLICY job_inputs_api_insert ON job_inputs
  FOR INSERT TO csx_api WITH CHECK (csx_is_member(project_id));
CREATE POLICY job_inputs_api_delete ON job_inputs
  FOR DELETE TO csx_api USING (csx_is_member(project_id));

CREATE POLICY audit_api_select ON audit_events
  FOR SELECT TO csx_api USING (project_id IS NOT NULL AND csx_is_member(project_id));
CREATE POLICY audit_api_insert ON audit_events
  FOR INSERT TO csx_api WITH CHECK (csx_current_user_id() IS NOT NULL);

-- Policies for csx_worker (can process jobs & ephemeral inputs only; no users/tokens/runs)
CREATE POLICY jobs_worker_all ON jobs
  FOR ALL TO csx_worker USING (true) WITH CHECK (true);
CREATE POLICY job_inputs_worker_all ON job_inputs
  FOR ALL TO csx_worker USING (true) WITH CHECK (true);
CREATE POLICY runs_worker_insert ON runs
  FOR INSERT TO csx_worker WITH CHECK (source = 'server_check');
CREATE POLICY audit_worker_insert ON audit_events
  FOR INSERT TO csx_worker WITH CHECK (true);

-- Least-privilege table grants
GRANT USAGE ON SCHEMA public TO csx_api, csx_worker;

GRANT SELECT, INSERT, UPDATE, DELETE ON
  users, api_tokens, projects, members, runs, jobs, idempotency_keys, rate_limits TO csx_api;
GRANT INSERT, DELETE ON job_inputs TO csx_api;
GRANT SELECT (job_id, project_id) ON job_inputs TO csx_api;
GRANT SELECT, INSERT ON audit_events TO csx_api;
GRANT USAGE, SELECT ON SEQUENCE audit_events_seq_seq TO csx_api;

GRANT SELECT, UPDATE ON jobs TO csx_worker;
GRANT SELECT, DELETE ON job_inputs TO csx_worker;
GRANT INSERT ON runs TO csx_worker;
GRANT SELECT, INSERT ON audit_events TO csx_worker;
GRANT USAGE, SELECT ON SEQUENCE audit_events_seq_seq TO csx_worker;

REVOKE UPDATE, DELETE, TRUNCATE ON audit_events FROM csx_api, csx_worker;
"""

DOWN_SQL = """
DROP TABLE IF EXISTS rate_limits;
DROP TABLE IF EXISTS idempotency_keys;
DROP TRIGGER IF EXISTS audit_events_no_update_delete ON audit_events;
DROP FUNCTION IF EXISTS forbid_audit_mutation();
DROP TABLE IF EXISTS audit_events;
DROP TABLE IF EXISTS job_inputs;
DROP TABLE IF EXISTS jobs;
DROP TABLE IF EXISTS runs;
DROP TABLE IF EXISTS api_tokens;
DROP TABLE IF EXISTS members;
DROP TABLE IF EXISTS projects;
DROP TABLE IF EXISTS users;
DROP FUNCTION IF EXISTS csx_is_member(uuid);
DROP FUNCTION IF EXISTS csx_current_user_id();
"""


def upgrade() -> None:
    op.execute(UP_SQL)


def downgrade() -> None:
    op.execute(DOWN_SQL)
