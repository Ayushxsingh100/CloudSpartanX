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
    (source = 'uploaded' AND status = 'claim' AND reported_status IS NOT NULL)
    OR (source = 'server_check' AND status IN ('pass', 'block', 'not_checked'))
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
  action text NOT NULL CHECK (action ~ '^[a-z_.]{1,80}$'),
  target_id text NOT NULL DEFAULT '' CHECK (target_id !~ '\\n' AND char_length(target_id) <= 120),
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

-- Helpers that read members without going through its own policies again.
CREATE OR REPLACE FUNCTION csx_is_member(p_project_id uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT EXISTS (
    SELECT 1 FROM members
    WHERE project_id = p_project_id AND user_id = csx_current_user_id()
  );
$$;
CREATE OR REPLACE FUNCTION csx_has_role(p_project_id uuid, p_roles text[]) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT EXISTS (
    SELECT 1 FROM members
    WHERE project_id = p_project_id AND user_id = csx_current_user_id() AND role = ANY (p_roles)
  );
$$;
CREATE OR REPLACE FUNCTION csx_has_no_members(p_project_id uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT NOT EXISTS (SELECT 1 FROM members WHERE project_id = p_project_id);
$$;
CREATE OR REPLACE FUNCTION csx_shares_project(p_user_id uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT EXISTS (
    SELECT 1 FROM members mine JOIN members other USING (project_id)
    WHERE mine.user_id = csx_current_user_id() AND other.user_id = p_user_id
  );
$$;

-- Sign-in runs before the user is known, so it gets two narrow functions instead of table access.
CREATE OR REPLACE FUNCTION csx_find_token(p_hash text)
RETURNS TABLE (id uuid, user_id uuid, project_id uuid, read_only boolean,
               expires_at timestamptz, revoked_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT t.id, t.user_id, t.project_id, t.read_only, t.expires_at, t.revoked_at
  FROM api_tokens t WHERE t.token_hash = p_hash;
$$;
CREATE OR REPLACE FUNCTION csx_sign_in(p_subject text, p_display_name text) RETURNS uuid
LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
  INSERT INTO users (provider, provider_subject, display_name)
  VALUES ('supabase', p_subject, p_display_name)
  ON CONFLICT (provider, provider_subject) DO UPDATE SET display_name = EXCLUDED.display_name
  RETURNING id;
$$;

-- The only way to write history: it takes the lock, reads the last hash and adds the next event.
CREATE OR REPLACE FUNCTION csx_append_audit(
  p_project_id uuid, p_actor_id uuid, p_action text, p_target_id text
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_prev text;
  v_at timestamptz;
BEGIN
  IF session_user = 'csx_api' AND p_actor_id IS DISTINCT FROM csx_current_user_id() THEN
    RAISE EXCEPTION 'audit actor must be the signed-in user';
  END IF;
  IF session_user = 'csx_worker'
     AND (p_actor_id IS NOT NULL OR NOT starts_with(p_action, 'job.')) THEN
    RAISE EXCEPTION 'the worker can only record jobs';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('audit:' || coalesce(p_project_id::text, ''), 0));
  SELECT event_hash INTO v_prev FROM audit_events
    WHERE project_id IS NOT DISTINCT FROM p_project_id ORDER BY seq DESC LIMIT 1;
  v_prev := coalesce(v_prev, repeat('0', 64));
  v_at := clock_timestamp();
  INSERT INTO audit_events
    (project_id, actor_id, action, target_id, prev_hash, event_hash, created_at)
  VALUES (p_project_id, p_actor_id, p_action, p_target_id, v_prev,
    encode(sha256(convert_to(concat_ws(chr(10),
      coalesce(p_project_id::text, ''), coalesce(p_actor_id::text, ''), p_action, p_target_id,
      to_char(v_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US'), v_prev), 'UTF8')), 'hex'),
    v_at);
END;
$$;

REVOKE EXECUTE ON FUNCTION csx_is_member(uuid), csx_has_role(uuid, text[]),
  csx_has_no_members(uuid), csx_shares_project(uuid), csx_find_token(text),
  csx_sign_in(text, text), csx_append_audit(uuid, uuid, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION csx_is_member(uuid), csx_has_role(uuid, text[]),
  csx_has_no_members(uuid), csx_shares_project(uuid), csx_find_token(text),
  csx_sign_in(text, text), csx_append_audit(uuid, uuid, text, text) TO csx_api;
GRANT EXECUTE ON FUNCTION csx_append_audit(uuid, uuid, text, text) TO csx_worker;

-- Row level security. The runtime roles own nothing, so it always applies to them.
ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE api_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE projects ENABLE ROW LEVEL SECURITY;
ALTER TABLE members ENABLE ROW LEVEL SECURITY;
ALTER TABLE runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE job_inputs ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE idempotency_keys ENABLE ROW LEVEL SECURITY;

-- Policies for csx_api. They repeat the role table of the API, as a second wall.
CREATE POLICY users_api_select ON users FOR SELECT TO csx_api
  USING (id = csx_current_user_id() OR csx_shares_project(id));
CREATE POLICY users_api_delete ON users FOR DELETE TO csx_api USING (id = csx_current_user_id());
CREATE POLICY tokens_api_all ON api_tokens FOR ALL TO csx_api
  USING (user_id = csx_current_user_id())
  WITH CHECK (user_id = csx_current_user_id()
    AND (project_id IS NULL OR csx_is_member(project_id)));
CREATE POLICY idempotency_api_all ON idempotency_keys FOR ALL TO csx_api
  USING (user_id = csx_current_user_id())
  WITH CHECK (user_id = csx_current_user_id() AND csx_is_member(project_id));

CREATE POLICY projects_api_select ON projects FOR SELECT TO csx_api USING (csx_is_member(id));
CREATE POLICY projects_api_insert ON projects FOR INSERT TO csx_api
  WITH CHECK (csx_current_user_id() IS NOT NULL);
CREATE POLICY projects_api_update ON projects FOR UPDATE TO csx_api
  USING (csx_has_role(id, '{owner}')) WITH CHECK (csx_has_role(id, '{owner}'));
CREATE POLICY projects_api_delete ON projects FOR DELETE TO csx_api
  USING (csx_has_role(id, '{owner}'));

CREATE POLICY members_api_select ON members FOR SELECT TO csx_api USING (csx_is_member(project_id));
-- Only an owner adds members. The one exception is the first owner of a new, empty project.
CREATE POLICY members_api_insert ON members FOR INSERT TO csx_api WITH CHECK (
  csx_has_role(project_id, '{owner}')
  OR (user_id = csx_current_user_id() AND role = 'owner' AND csx_has_no_members(project_id))
);
CREATE POLICY members_api_update ON members FOR UPDATE TO csx_api
  USING (csx_has_role(project_id, '{owner}')) WITH CHECK (csx_has_role(project_id, '{owner}'));
CREATE POLICY members_api_delete ON members FOR DELETE TO csx_api
  USING (csx_has_role(project_id, '{owner}'));

CREATE POLICY runs_api_select ON runs FOR SELECT TO csx_api USING (csx_is_member(project_id));
CREATE POLICY runs_api_insert ON runs FOR INSERT TO csx_api
  WITH CHECK (csx_has_role(project_id, '{owner,approver}') AND source = 'uploaded');
CREATE POLICY runs_api_delete ON runs FOR DELETE TO csx_api
  USING (csx_has_role(project_id, '{owner}'));

CREATE POLICY jobs_api_select ON jobs FOR SELECT TO csx_api USING (csx_is_member(project_id));
CREATE POLICY jobs_api_insert ON jobs FOR INSERT TO csx_api WITH CHECK (
  csx_has_role(project_id, '{owner,approver}') AND status = 'queued' AND result IS NULL
);
CREATE POLICY jobs_api_update ON jobs FOR UPDATE TO csx_api
  USING (csx_has_role(project_id, '{owner,approver}'))
  WITH CHECK (csx_has_role(project_id, '{owner,approver}')
    AND status IN ('queued', 'cancelled') AND result IS NULL);

CREATE POLICY job_inputs_api_select ON job_inputs FOR SELECT TO csx_api
  USING (csx_is_member(project_id));
CREATE POLICY job_inputs_api_insert ON job_inputs FOR INSERT TO csx_api
  WITH CHECK (csx_has_role(project_id, '{owner,approver}'));
CREATE POLICY job_inputs_api_delete ON job_inputs FOR DELETE TO csx_api
  USING (csx_has_role(project_id, '{owner,approver}'));

CREATE POLICY audit_api_select ON audit_events FOR SELECT TO csx_api
  USING (csx_has_role(project_id, '{owner,approver}'));

-- Policies for csx_worker (jobs, their short-lived files, and clean-up; no users or tokens).
CREATE POLICY jobs_worker_select ON jobs FOR SELECT TO csx_worker USING (true);
CREATE POLICY jobs_worker_update ON jobs FOR UPDATE TO csx_worker USING (true) WITH CHECK (true);
CREATE POLICY job_inputs_worker_select ON job_inputs FOR SELECT TO csx_worker USING (true);
CREATE POLICY job_inputs_worker_delete ON job_inputs FOR DELETE TO csx_worker USING (true);
CREATE POLICY runs_worker_insert ON runs FOR INSERT TO csx_worker
  WITH CHECK (source = 'server_check');
CREATE POLICY idempotency_worker_select ON idempotency_keys FOR SELECT TO csx_worker USING (true);
CREATE POLICY idempotency_worker_delete ON idempotency_keys FOR DELETE TO csx_worker
  USING (expires_at <= now());

-- Least-privilege table grants
GRANT USAGE ON SCHEMA public TO csx_api, csx_worker;

GRANT SELECT, DELETE ON users TO csx_api;
GRANT SELECT, INSERT, UPDATE ON api_tokens TO csx_api;
GRANT SELECT, INSERT, UPDATE, DELETE ON
  projects, members, idempotency_keys, rate_limits TO csx_api;
GRANT SELECT, INSERT, DELETE ON runs TO csx_api;
GRANT SELECT, INSERT, UPDATE ON jobs TO csx_api;
GRANT INSERT, DELETE ON job_inputs TO csx_api;
GRANT SELECT (job_id, project_id) ON job_inputs TO csx_api;
GRANT SELECT ON audit_events TO csx_api;

GRANT SELECT, UPDATE ON jobs TO csx_worker;
GRANT SELECT, DELETE ON job_inputs TO csx_worker;
GRANT INSERT ON runs TO csx_worker;
GRANT SELECT (expires_at), DELETE ON idempotency_keys TO csx_worker;
GRANT SELECT (window_start), DELETE ON rate_limits TO csx_worker;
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
DROP FUNCTION IF EXISTS csx_append_audit(uuid, uuid, text, text);
DROP FUNCTION IF EXISTS csx_sign_in(text, text);
DROP FUNCTION IF EXISTS csx_find_token(text);
DROP FUNCTION IF EXISTS csx_shares_project(uuid);
DROP FUNCTION IF EXISTS csx_has_no_members(uuid);
DROP FUNCTION IF EXISTS csx_has_role(uuid, text[]);
DROP FUNCTION IF EXISTS csx_is_member(uuid);
DROP FUNCTION IF EXISTS csx_current_user_id();
"""


def upgrade() -> None:
    op.get_bind().exec_driver_sql(UP_SQL)  # plain SQL: a colon is not a parameter here


def downgrade() -> None:
    op.get_bind().exec_driver_sql(DOWN_SQL)
