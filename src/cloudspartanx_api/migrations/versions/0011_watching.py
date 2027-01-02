"""Watching the product itself: who asked, numbers, incidents, retention (Phase 26).

Revision ID: 0011_watching
Revises: 0010_website
"""

from alembic import op

revision = "0011_watching"
down_revision = "0010_website"
branch_labels = None
depends_on = None

_CARRIED = ("jobs", "outbox_events", "connection_deliveries", "ai_runs")
_ROLES = "csx_api, csx_worker, csx_sender, csx_ai"

_TABLES = """
CREATE TABLE security_events (
  seq bigserial PRIMARY KEY,
  kind text NOT NULL CHECK (kind IN
    ('bad_token', 'foreign_project', 'large_export', 'role_raised')),
  project_id uuid NULL REFERENCES projects(id) ON DELETE CASCADE,
  user_id uuid NULL,
  subject text NOT NULL DEFAULT '' CHECK (char_length(subject) <= 80),
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX security_events_kind_idx ON security_events (kind, created_at);

CREATE TABLE incidents (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  project_id uuid NULL REFERENCES projects(id) ON DELETE CASCADE,
  kind text NOT NULL CHECK (kind ~ '^[a-z_]{1,40}$'),
  subject text NOT NULL DEFAULT '' CHECK (char_length(subject) <= 80),
  severity text NOT NULL CHECK (severity IN ('Critical', 'High', 'Medium')),
  state text NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'contained', 'solved', 'reviewed')),
  title text NOT NULL CHECK (char_length(title) <= 200),
  evidence jsonb NOT NULL,
  assignee uuid NULL REFERENCES users(id) ON DELETE SET NULL,
  result text NOT NULL DEFAULT '' CHECK (char_length(result) <= 2000),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CHECK (state NOT IN ('solved', 'reviewed') OR char_length(btrim(result)) > 0)
);
CREATE UNIQUE INDEX incidents_one_live_idx ON incidents
  (coalesce(project_id, '00000000-0000-0000-0000-000000000000'::uuid), kind, subject)
  WHERE state IN ('open', 'contained');

CREATE TABLE incident_events (
  seq bigserial PRIMARY KEY,
  incident_id uuid NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  project_id uuid NULL REFERENCES projects(id) ON DELETE CASCADE,
  what text NOT NULL CHECK (char_length(what) BETWEEN 1 AND 600),
  who uuid NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE OR REPLACE FUNCTION csx_forbid_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'this history is only added to';
END;
$$;
CREATE TRIGGER incident_events_no_update BEFORE UPDATE ON incident_events
  FOR EACH ROW EXECUTE FUNCTION csx_forbid_change();

CREATE TABLE approval_stops (
  project_id uuid PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
  stopped_by uuid NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE retention_rules (
  project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  kind text NOT NULL CHECK (kind IN ('snapshots', 'runs', 'jobs', 'chat', 'ai', 'messages',
    'audit')),
  days integer NOT NULL CHECK (days BETWEEN 1 AND 3650),
  CHECK (kind <> 'audit' OR days >= 365),
  PRIMARY KEY (project_id, kind)
);
"""

# Approvals that an owner has stopped are refused by the database too.
_STOP = """
CREATE FUNCTION csx_refuse_when_stopped() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
  IF EXISTS (SELECT 1 FROM approval_stops WHERE project_id = NEW.project_id) THEN
    IF TG_TABLE_NAME = 'fix_approvals' THEN
      RAISE EXCEPTION 'approvals are stopped';
    END IF;
    IF NEW.state = 'approved' THEN
      IF TG_OP = 'INSERT' OR OLD.state IS DISTINCT FROM 'approved' THEN
        RAISE EXCEPTION 'approvals are stopped';
      END IF;
    END IF;
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER fixes_stopped BEFORE INSERT OR UPDATE ON fixes
  FOR EACH ROW EXECUTE FUNCTION csx_refuse_when_stopped();
CREATE TRIGGER fix_approvals_stopped BEFORE INSERT ON fix_approvals
  FOR EACH ROW EXECUTE FUNCTION csx_refuse_when_stopped();
"""

_EVENTS = """
CREATE FUNCTION csx_security_event(p_kind text, p_project uuid, p_user uuid, p_subject text)
RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
  INSERT INTO security_events (kind, project_id, user_id, subject)
  SELECT p_kind, (SELECT id FROM projects WHERE id = p_project), p_user, left(p_subject, 80)
  -- A flood of the same event is counted up to a limit and then not stored again.
  WHERE (SELECT count(*) FROM security_events WHERE kind = p_kind
         AND subject = left(p_subject, 80) AND created_at > now() - interval '10 minutes') < 100;
$$;

CREATE FUNCTION csx_note_role() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
  IF TG_TABLE_NAME = 'members' THEN
    IF NEW.role IN ('owner', 'approver') AND NEW.user_id IS DISTINCT FROM csx_current_user_id()
       THEN
      IF TG_OP = 'INSERT' OR OLD.role NOT IN ('owner', 'approver') THEN
        PERFORM csx_security_event('role_raised', NEW.project_id, NEW.user_id,
          NEW.user_id::text);
      END IF;
    END IF;
  ELSIF TG_TABLE_NAME = 'team_members' THEN
    PERFORM csx_security_event('role_raised', t.project_id, NEW.user_id, NEW.user_id::text)
      FROM team_projects t WHERE t.team_id = NEW.team_id AND t.role IN ('owner', 'approver');
  ELSIF NEW.role IN ('owner', 'approver') THEN
    PERFORM csx_security_event('role_raised', NEW.project_id, m.user_id, m.user_id::text)
      FROM team_members m WHERE m.team_id = NEW.team_id;
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER members_role_noted AFTER INSERT OR UPDATE OF role ON members
  FOR EACH ROW EXECUTE FUNCTION csx_note_role();
CREATE TRIGGER team_members_role_noted AFTER INSERT ON team_members
  FOR EACH ROW EXECUTE FUNCTION csx_note_role();
CREATE TRIGGER team_projects_role_noted AFTER INSERT OR UPDATE OF role ON team_projects
  FOR EACH ROW EXECUTE FUNCTION csx_note_role();
"""

# Projects whose audit chain does not compute again.
_CHAIN = """
CREATE FUNCTION csx_broken_chains() RETURNS TABLE (project_id uuid)
LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT DISTINCT e.project_id FROM (
    SELECT a.project_id, a.prev_hash, a.event_hash,
      coalesce(lag(a.event_hash) OVER (PARTITION BY a.project_id ORDER BY a.seq),
        repeat('0', 64)) AS expected,
      encode(sha256(convert_to(concat_ws(chr(10), coalesce(a.project_id::text, ''),
        coalesce(a.actor_id::text, ''), a.action, a.target_id,
        to_char(a.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US'),
        coalesce(lag(a.event_hash) OVER (PARTITION BY a.project_id ORDER BY a.seq),
          repeat('0', 64))), 'UTF8')), 'hex') AS computed
    FROM audit_events a) e
  WHERE e.prev_hash <> e.expected OR e.event_hash <> e.computed;
$$;
"""

_DETECT = """
CREATE FUNCTION csx_incident(p_project uuid, p_kind text, p_subject text, p_severity text,
  p_title text, p_evidence jsonb, p_happened timestamptz) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_person uuid;
  v_id uuid;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended('incident:' || coalesce(p_project::text, '')
    || ':' || p_kind || ':' || p_subject, 0));
  IF EXISTS (SELECT 1 FROM incidents WHERE project_id IS NOT DISTINCT FROM p_project
             AND kind = p_kind AND subject = p_subject
             AND (state IN ('open', 'contained') OR updated_at >= p_happened)) THEN
    RETURN 0;
  END IF;
  SELECT user_id INTO v_person FROM members WHERE project_id = p_project AND role = 'owner'
    ORDER BY created_at, user_id LIMIT 1;
  IF v_person IS NULL THEN
    SELECT id INTO v_person FROM users ORDER BY created_at, id LIMIT 1;
  END IF;
  INSERT INTO incidents (project_id, kind, subject, severity, title, evidence, assignee)
  VALUES (p_project, p_kind, p_subject, p_severity, p_title, p_evidence, v_person)
  RETURNING id INTO v_id;
  INSERT INTO incident_events (incident_id, project_id, what, created_at)
  VALUES (v_id, p_project, 'It happened', p_happened),
         (v_id, p_project, 'Noticed by the program', clock_timestamp());
  IF p_project IS NOT NULL THEN
    PERFORM csx_append_audit(p_project, NULL, 'incident.opened', v_id::text);
  END IF;
  RETURN 1;
END;
$$;

CREATE FUNCTION csx_detect() RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v record;
  n integer := 0;
  recent timestamptz := now() - interval '10 minutes';
BEGIN
  FOR v IN SELECT subject, count(*) AS n, max(created_at) AS at FROM security_events
    WHERE kind = 'bad_token' AND created_at > recent GROUP BY subject HAVING count(*) >= 10 LOOP
    n := n + csx_incident(NULL, 'wrong_tokens', v.subject, 'High',
      'Many wrong tokens from one address', jsonb_build_object('tries', v.n), v.at);
  END LOOP;
  FOR v IN SELECT subject, count(*) AS n, max(created_at) AS at FROM security_events
    WHERE kind = 'foreign_project' AND created_at > recent GROUP BY subject
    HAVING count(*) >= 10 LOOP
    n := n + csx_incident(NULL, 'foreign_projects', v.subject, 'High',
      'One person looks for projects of others', jsonb_build_object('tries', v.n), v.at);
  END LOOP;
  FOR v IN SELECT project_id, subject, count(*) AS n, max(created_at) AS at
    FROM security_events WHERE kind = 'large_export' AND created_at > recent
    GROUP BY project_id, subject LOOP
    n := n + csx_incident(v.project_id, 'large_export', v.subject, 'High',
      'A very large export was made', jsonb_build_object('exports', v.n), v.at);
  END LOOP;
  FOR v IN SELECT a.project_id, a.user_id, a.fix_id, a.created_at AS at FROM fix_approvals a
    WHERE a.created_at > recent AND EXISTS (SELECT 1 FROM security_events s
      WHERE s.kind = 'role_raised' AND s.project_id = a.project_id AND s.user_id = a.user_id
        AND s.created_at > a.created_at - interval '1 hour' AND s.created_at <= a.created_at) LOOP
    n := n + csx_incident(v.project_id, 'new_role_approved', v.user_id::text, 'High',
      'A role was made higher and used for an approval within an hour',
      jsonb_build_object('fix_id', v.fix_id), v.at);
  END LOOP;
  FOR v IN SELECT a.project_id, a.user_id, a.fix_id, a.created_at AS at FROM fix_approvals a
    JOIN fixes x ON x.id = a.fix_id
    WHERE a.created_at > recent AND a.created_at - x.created_at < interval '5 seconds' LOOP
    n := n + csx_incident(v.project_id, 'fast_approval', v.fix_id::text, 'Medium',
      'An approval came faster than a person can read the change',
      jsonb_build_object('fix_id', v.fix_id), v.at);
  END LOOP;
  FOR v IN SELECT c.project_id FROM csx_broken_chains() c WHERE c.project_id IS NOT NULL
    AND EXISTS (SELECT 1 FROM projects p WHERE p.id = c.project_id) LOOP
    -- The chain stays broken, so one incident is enough however often it is looked at.
    IF NOT EXISTS (SELECT 1 FROM incidents WHERE project_id = v.project_id
                   AND kind = 'broken_chain') THEN
      n := n + csx_incident(v.project_id, 'broken_chain', '', 'Critical',
        'The audit chain is broken', '{}'::jsonb, now());
    END IF;
  END LOOP;
  FOR v IN SELECT project_id, count(*) AS n, max(finished_at) AS at FROM ai_runs
    WHERE finished_at > recent AND (position('text of the model was refused' IN reason) > 0
      OR position('second model refused' IN reason) > 0)
    GROUP BY project_id HAVING count(*) >= 3 LOOP
    n := n + csx_incident(v.project_id, 'ai_attack', '', 'High',
      'The answers of the AI were refused again and again',
      jsonb_build_object('refused', v.n), v.at);
  END LOOP;
  FOR v IN SELECT project_id, id, emergency_at AS at FROM fixes
    WHERE emergency_at > recent LOOP
    n := n + csx_incident(v.project_id, 'emergency_path', v.id::text, 'High',
      'A change was approved by the emergency path', jsonb_build_object('fix_id', v.id), v.at);
  END LOOP;
  -- Nobody owns an incident that belongs to no project, so the program closes it when it has
  -- been quiet for a day.
  WITH closed AS (
    UPDATE incidents i SET state = 'solved', updated_at = clock_timestamp(),
      result = 'No new tries for a day. Closed by the program.'
    WHERE i.project_id IS NULL AND i.state IN ('open', 'contained')
      AND i.created_at < now() - interval '1 day'
      AND NOT EXISTS (SELECT 1 FROM security_events s WHERE s.subject = i.subject
        AND s.kind = CASE i.kind WHEN 'wrong_tokens' THEN 'bad_token' ELSE 'foreign_project' END
        AND s.created_at > now() - interval '1 day')
    RETURNING i.id
  )
  INSERT INTO incident_events (incident_id, what)
  SELECT id, 'Now solved: no new tries for a day' FROM closed;
  DELETE FROM security_events WHERE created_at < now() - interval '30 days';
  RETURN n;
END;
$$;
"""

# Totals only: no name, ID or organisation leaves this function.
_NUMBERS = """
CREATE FUNCTION csx_numbers() RETURNS TABLE (name text, label text, value double precision)
LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT 'csx_jobs', s, (SELECT count(*) FROM jobs WHERE status = s)::float8
    FROM unnest(ARRAY['queued', 'running', 'done', 'failed', 'cancelled']) s
  UNION ALL
  SELECT 'csx_jobs_oldest_age_seconds', '',
    coalesce(extract(epoch FROM now() - min(created_at)), 0)::float8
    FROM jobs WHERE status IN ('queued', 'running')
  UNION ALL
  SELECT 'csx_checks', s, (SELECT count(*) FROM runs WHERE source = 'server_check'
      AND status = s)::float8 FROM unnest(ARRAY['pass', 'block', 'not_checked']) s
  UNION ALL
  SELECT 'csx_scan_age_oldest_seconds', '',
    extract(epoch FROM now() - min(newest))::float8
    FROM (SELECT max(captured_at) AS newest FROM snapshots GROUP BY project_id) x
  UNION ALL
  SELECT 'csx_messages', s, (SELECT count(*) FROM connection_deliveries WHERE status = s)::float8
    + (SELECT count(*) FROM outbox_events WHERE status = s)::float8
    FROM unnest(ARRAY['waiting', 'sent', 'failed']) s
  UNION ALL
  SELECT 'csx_message_oldest_failing_age_seconds', '',
    coalesce(extract(epoch FROM now() - min(at)), 0)::float8
    FROM (SELECT created_at AS at FROM connection_deliveries
            WHERE attempts > 0 AND status IN ('waiting', 'failed')
          UNION ALL SELECT created_at FROM outbox_events
            WHERE attempts > 0 AND status IN ('waiting', 'failed')) m
  UNION ALL
  SELECT 'csx_ai_runs', s, (SELECT count(*) FROM ai_runs WHERE state = s)::float8
    FROM unnest(ARRAY['facts', 'waiting', 'running', 'done']) s
  UNION ALL
  SELECT 'csx_ai_model_failures', '', count(*)::float8 FROM ai_runs
    WHERE finished_at > now() - interval '10 minutes' AND position('the model failed' IN reason) > 0
  UNION ALL
  SELECT 'csx_ai_tokens', 'in', coalesce(sum(tokens_in), 0)::float8 FROM ai_runs
  UNION ALL
  SELECT 'csx_ai_tokens', 'out', coalesce(sum(tokens_out), 0)::float8 FROM ai_runs
  UNION ALL
  SELECT 'csx_audit_chain_broken', '', count(*)::float8 FROM csx_broken_chains()
  UNION ALL
  SELECT 'csx_incidents_open', k,
    (SELECT count(*) FROM incidents WHERE kind = k AND state IN ('open', 'contained'))::float8
    FROM unnest(ARRAY['wrong_tokens', 'foreign_projects', 'large_export', 'new_role_approved',
      'fast_approval', 'broken_chain', 'ai_attack', 'emergency_path']) k
$$;
"""

# The worker may now also record that it opened an incident.
_APPEND = """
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
     AND (p_actor_id IS NOT NULL OR NOT (starts_with(p_action, 'job.')
       OR p_action = 'incident.opened')) THEN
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

-- History is deleted only together with the whole organisation, never changed.
CREATE OR REPLACE FUNCTION forbid_audit_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' AND current_setting('csx.purge', true) = 'on'
     AND NOT EXISTS (SELECT 1 FROM projects WHERE id = OLD.project_id) THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'audit_events is append-only';
END;
$$;
"""

_OWNER = """
CREATE FUNCTION csx_purge_organisation(p_org uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_projects uuid[];
BEGIN
  IF NOT EXISTS (SELECT 1 FROM organisation_admins WHERE organisation_id = p_org
                 AND user_id = csx_current_user_id()) THEN
    RAISE EXCEPTION 'only an owner of the organisation deletes it';
  END IF;
  SELECT coalesce(array_agg(id), '{}') INTO v_projects FROM projects
    WHERE organisation_id = p_org;
  DELETE FROM projects WHERE id = ANY (v_projects);
  DELETE FROM idempotency_keys WHERE project_id = ANY (v_projects);
  DELETE FROM api_tokens WHERE project_id = ANY (v_projects);
  PERFORM set_config('csx.purge', 'on', true);
  DELETE FROM audit_events WHERE project_id = ANY (v_projects);
  PERFORM set_config('csx.purge', 'off', true);
  DELETE FROM organisations WHERE id = p_org;
END;
$$;

-- Every row of one organisation: each table with a project column is found by itself, so a new
-- table is never forgotten. Hashes of tokens and of invitation codes are left out.
CREATE FUNCTION csx_export_organisation(p_org uuid) RETURNS TABLE (kind text, item jsonb)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_projects uuid[];
  t text;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM organisation_admins WHERE organisation_id = p_org
                 AND user_id = csx_current_user_id()) THEN
    RAISE EXCEPTION 'only an owner of the organisation takes the data out';
  END IF;
  SELECT coalesce(array_agg(id), '{}') INTO v_projects FROM projects
    WHERE organisation_id = p_org;
  RETURN QUERY SELECT 'organisations'::text, to_jsonb(x) FROM organisations x WHERE x.id = p_org;
  RETURN QUERY SELECT 'projects'::text, to_jsonb(x) FROM projects x
    WHERE x.organisation_id = p_org;
  FOR t IN SELECT c.table_name::text FROM information_schema.columns c
    JOIN information_schema.tables s USING (table_schema, table_name)
    WHERE c.table_schema = 'public' AND c.column_name = 'project_id'
      AND s.table_type = 'BASE TABLE' ORDER BY 1 LOOP
    RETURN QUERY EXECUTE 'SELECT ' || quote_literal(t) || '::text, to_jsonb(x) - ''token_hash'' '
      || '- ''code_hash'' FROM ' || quote_ident(t) || ' x WHERE x.project_id = ANY ($1)'
      USING v_projects;
  END LOOP;
  FOR t IN SELECT unnest(ARRAY['organisation_admins', 'organisation_blocked', 'teams']) LOOP
    RETURN QUERY EXECUTE 'SELECT ' || quote_literal(t) || '::text, to_jsonb(x) FROM '
      || quote_ident(t) || ' x WHERE x.organisation_id = $1' USING p_org;
  END LOOP;
  FOR t IN SELECT unnest(ARRAY['team_members', 'team_groups']) LOOP
    RETURN QUERY EXECUTE 'SELECT ' || quote_literal(t) || '::text, to_jsonb(x) FROM '
      || quote_ident(t) || ' x JOIN teams m ON m.id = x.team_id WHERE m.organisation_id = $1'
      USING p_org;
  END LOOP;
  FOR t IN SELECT unnest(ARRAY['github_inbox', 'github_deliveries']) LOOP
    RETURN QUERY EXECUTE 'SELECT ' || quote_literal(t) || '::text, to_jsonb(x) FROM '
      || quote_ident(t) || ' x JOIN connections c ON c.id = x.connection_id '
      || 'WHERE c.project_id = ANY ($1)' USING v_projects;
  END LOOP;
  RETURN QUERY SELECT 'users'::text, jsonb_build_object('id', u.id, 'display_name',
      u.display_name) FROM users u
    WHERE u.id IN (SELECT user_id FROM members WHERE project_id = ANY (v_projects)
      UNION SELECT user_id FROM organisation_admins WHERE organisation_id = p_org
      UNION SELECT tm.user_id FROM team_members tm JOIN teams te ON te.id = tm.team_id
        WHERE te.organisation_id = p_org);
END;
$$;

-- What the rules would remove, and with p_trial false removes it. Nothing is removed while an
-- incident of the project is open. The newest scan of each account and region, the check of
-- every fix, the scan that proves a trusted fix, the findings and the audit stay.
CREATE FUNCTION csx_retention(p_project uuid, p_trial boolean)
RETURNS TABLE (kind text, rows_count bigint, held boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
#variable_conflict use_column
DECLARE
  r record;
  v_held boolean;
  v_ids uuid[];
  v_old timestamptz;
BEGIN
  IF NOT csx_has_role(p_project, ARRAY['owner']) THEN
    RAISE EXCEPTION 'only an owner removes data';
  END IF;
  v_held := EXISTS (SELECT 1 FROM incidents i WHERE i.project_id = p_project
                    AND i.state IN ('open', 'contained'));
  FOR r IN SELECT x.kind, x.days FROM retention_rules x WHERE x.project_id = p_project
    AND x.kind <> 'audit' ORDER BY x.kind LOOP
    v_old := now() - make_interval(days => r.days);
    v_ids := '{}';
    IF r.kind = 'snapshots' THEN
      SELECT coalesce(array_agg(s.id), '{}') INTO v_ids FROM snapshots s
      WHERE s.project_id = p_project AND s.captured_at < v_old
        AND s.id NOT IN (SELECT DISTINCT ON (account_hash, region) id FROM snapshots
          WHERE project_id = p_project ORDER BY account_hash, region, captured_at DESC, id DESC)
        AND NOT EXISTS (SELECT 1 FROM fixes f WHERE f.project_id = p_project
          AND f.trusted_at = s.captured_at);
    ELSIF r.kind = 'runs' THEN
      SELECT coalesce(array_agg(u.id), '{}') INTO v_ids FROM runs u
      WHERE u.project_id = p_project AND u.created_at < v_old
        AND NOT EXISTS (SELECT 1 FROM fixes f WHERE f.check_run_id = u.id);
    ELSIF r.kind = 'jobs' THEN
      SELECT coalesce(array_agg(j.id), '{}') INTO v_ids FROM jobs j
      WHERE j.project_id = p_project AND j.created_at < v_old
        AND j.status IN ('done', 'failed', 'cancelled')
        AND NOT EXISTS (SELECT 1 FROM runs u JOIN fixes f ON f.check_run_id = u.id
          WHERE u.job_id = j.id);
    ELSIF r.kind = 'chat' THEN
      SELECT coalesce(array_agg(t.id), '{}') INTO v_ids FROM chat_talks t
      WHERE t.project_id = p_project AND t.created_at < v_old;
    ELSIF r.kind = 'ai' THEN
      SELECT coalesce(array_agg(a.id), '{}') INTO v_ids FROM ai_runs a
      WHERE a.project_id = p_project AND a.created_at < v_old AND a.state <> 'running';
    ELSE
      SELECT coalesce(array_agg(d.id), '{}') INTO v_ids FROM connection_deliveries d
      WHERE d.project_id = p_project AND d.created_at < v_old AND d.status <> 'waiting';
    END IF;
    kind := r.kind;
    rows_count := cardinality(v_ids);
    held := v_held;
    RETURN NEXT;
    IF NOT p_trial AND NOT v_held THEN
      IF r.kind = 'snapshots' THEN DELETE FROM snapshots WHERE id = ANY (v_ids);
      ELSIF r.kind = 'runs' THEN DELETE FROM runs WHERE id = ANY (v_ids);
      ELSIF r.kind = 'jobs' THEN DELETE FROM jobs WHERE id = ANY (v_ids);
      ELSIF r.kind = 'chat' THEN DELETE FROM chat_talks WHERE id = ANY (v_ids);
      ELSIF r.kind = 'ai' THEN DELETE FROM ai_runs WHERE id = ANY (v_ids);
      ELSE DELETE FROM connection_deliveries WHERE id = ANY (v_ids);
      END IF;
    END IF;
  END LOOP;
END;
$$;

-- End every token of one person of this project. A token cannot be brought back.
CREATE FUNCTION csx_end_tokens(p_project uuid, p_user uuid) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_count integer;
BEGIN
  IF NOT csx_has_role(p_project, ARRAY['owner']) THEN
    RAISE EXCEPTION 'only an owner ends the tokens of a person';
  END IF;
  -- Somebody who was only added to a project, and never did anything in it, keeps their tokens:
  -- an owner of another project cannot sign them out by adding them.
  IF cardinality(csx_roles_of(p_project, p_user)) = 0 OR NOT EXISTS
     (SELECT 1 FROM audit_events WHERE project_id = p_project AND actor_id = p_user) THEN
    RETURN NULL;
  END IF;
  UPDATE api_tokens SET revoked_at = now() WHERE user_id = p_user AND revoked_at IS NULL;
  GET DIAGNOSTICS v_count = ROW_COUNT;
  RETURN v_count;
END;
$$;
"""

_RIGHTS = """
ALTER TABLE security_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE incidents ENABLE ROW LEVEL SECURITY;
ALTER TABLE incident_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE approval_stops ENABLE ROW LEVEL SECURITY;
ALTER TABLE retention_rules ENABLE ROW LEVEL SECURITY;
CREATE POLICY incidents_api ON incidents FOR SELECT TO csx_api
  USING (project_id IS NOT NULL AND csx_is_member(project_id));
CREATE POLICY incidents_api_write ON incidents FOR UPDATE TO csx_api
  USING (project_id IS NOT NULL AND csx_has_role(project_id, ARRAY['owner']))
  WITH CHECK (project_id IS NOT NULL AND csx_has_role(project_id, ARRAY['owner']));
CREATE POLICY incident_events_api ON incident_events FOR SELECT TO csx_api
  USING (project_id IS NOT NULL AND csx_is_member(project_id));
CREATE POLICY incident_events_api_add ON incident_events FOR INSERT TO csx_api
  WITH CHECK (project_id IS NOT NULL AND csx_has_role(project_id, ARRAY['owner'])
    AND who = csx_current_user_id());
CREATE POLICY stops_api_select ON approval_stops FOR SELECT TO csx_api
  USING (csx_is_member(project_id));
CREATE POLICY stops_api_write ON approval_stops FOR ALL TO csx_api
  USING (csx_has_role(project_id, ARRAY['owner']))
  WITH CHECK (csx_has_role(project_id, ARRAY['owner']) AND stopped_by = csx_current_user_id());
CREATE POLICY retention_api_select ON retention_rules FOR SELECT TO csx_api
  USING (csx_is_member(project_id));
CREATE POLICY retention_api_write ON retention_rules FOR ALL TO csx_api
  USING (csx_has_role(project_id, ARRAY['owner']))
  WITH CHECK (csx_has_role(project_id, ARRAY['owner']));
GRANT SELECT ON incidents TO csx_api;
GRANT UPDATE (state, result, assignee, updated_at) ON incidents TO csx_api;
GRANT SELECT, INSERT ON incident_events TO csx_api;
GRANT USAGE ON SEQUENCE incident_events_seq_seq TO csx_api;
GRANT SELECT, INSERT, DELETE ON approval_stops TO csx_api;
GRANT SELECT, INSERT, UPDATE, DELETE ON retention_rules TO csx_api;
"""

_FUNCTIONS = (
    "csx_security_event(text, uuid, uuid, text)",
    "csx_broken_chains()",
    "csx_incident(uuid, text, text, text, text, jsonb, timestamptz)",
    "csx_detect()",
    "csx_numbers()",
    "csx_purge_organisation(uuid)",
    "csx_export_organisation(uuid)",
    "csx_retention(uuid, boolean)",
    "csx_end_tokens(uuid, uuid)",
)


def upgrade() -> None:
    for table in _CARRIED:
        for column, setting in (
            ("request_id", "csx.request_id"),
            ("trace_parent", "csx.trace_parent"),
        ):
            op.execute(f"ALTER TABLE {table} ADD COLUMN {column} text NULL")
            op.execute(
                f"ALTER TABLE {table} ALTER COLUMN {column} "
                f"SET DEFAULT nullif(current_setting('{setting}', true), '')"
            )
    for part in (_TABLES, _STOP, _EVENTS, _CHAIN, _DETECT, _NUMBERS, _APPEND, _OWNER, _RIGHTS):
        op.execute(part)
    for function in _FUNCTIONS:
        op.execute(f"REVOKE EXECUTE ON FUNCTION {function} FROM PUBLIC")
    op.execute(f"GRANT EXECUTE ON FUNCTION csx_numbers() TO {_ROLES}")
    op.execute("GRANT EXECUTE ON FUNCTION csx_security_event(text, uuid, uuid, text) TO csx_api")
    op.execute("GRANT EXECUTE ON FUNCTION csx_detect() TO csx_worker")
    op.execute("GRANT EXECUTE ON FUNCTION csx_purge_organisation(uuid) TO csx_api")
    op.execute("GRANT EXECUTE ON FUNCTION csx_export_organisation(uuid) TO csx_api")
    op.execute("GRANT EXECUTE ON FUNCTION csx_retention(uuid, boolean) TO csx_api")
    op.execute("GRANT EXECUTE ON FUNCTION csx_end_tokens(uuid, uuid) TO csx_api")


def downgrade() -> None:
    op.execute("DROP TRIGGER fixes_stopped ON fixes")
    op.execute("DROP TRIGGER fix_approvals_stopped ON fix_approvals")
    op.execute("DROP TRIGGER members_role_noted ON members")
    op.execute("DROP TRIGGER team_members_role_noted ON team_members")
    op.execute("DROP TRIGGER team_projects_role_noted ON team_projects")
    for function in ("csx_refuse_when_stopped()", "csx_note_role()", *_FUNCTIONS):
        op.execute(f"DROP FUNCTION {function}")
    op.execute(
        "DROP TABLE incident_events, incidents, security_events, approval_stops, retention_rules"
    )
    op.execute("DROP FUNCTION csx_forbid_change()")
    for table in _CARRIED:
        op.execute(f"ALTER TABLE {table} DROP COLUMN request_id, DROP COLUMN trace_parent")
    # The function that writes the audit also works for the older tables, so it stays. The delete
    # rule of the audit is strict again because no function sets csx.purge any more.
    op.execute(
        "CREATE OR REPLACE FUNCTION forbid_audit_mutation() RETURNS trigger LANGUAGE plpgsql AS "
        "$$ BEGIN RAISE EXCEPTION 'audit_events is append-only'; END; $$"
    )
