# Mistakes put in on purpose

For each important line below, a program changes the line in a copy of the product and runs the
tests named for it. The mistake is caught when a test fails. The tests must pass without the
mistake, and each run has its own new database.

    python tools/local_db.py start day
    python tools/mutate.py            # all of them; writes the table
    python tools/mutate.py M01 M12    # only these

The database itself forbids an automatic rule for production, so the same check in Python can
never matter alone. It is not in the list.

## Results

<!-- results -->
| Id | Area | The mistake | Result |
| --- | --- | --- | --- |
| M01 | rights | a viewer may write | caught by test_22_03_every_route_against_the_table_written_by_hand |
| M02 | rights | an engineer may approve | caught by test_22_03_every_route_against_the_table_written_by_hand |
| M03 | rights | an approver may administer a project | caught by test_22_03_every_route_against_the_table_written_by_hand |
| M04 | rights | a viewer may read the audit | caught by test_22_03_every_route_against_the_table_written_by_hand |
| M05 | rights | the right of a route is not asked | caught by test_22_03_every_route_against_the_table_written_by_hand |
| M06 | rights | a token of one project opens another | caught by test_tokens_create_list_revoke_and_scope_limits |
| M07 | rls | any member writes the rules for approvals | caught by test_22_04_the_database_says_the_same_as_python |
| M08 | rls | any member reads and writes invitations | caught by test_A_07_the_database_itself_keeps_people_apart |
| M09 | rls | an approval in the name of another person | caught by test_A_07_the_database_itself_keeps_people_apart |
| M10 | rls | the environments of every project are shown | caught by test_A_07_the_database_itself_keeps_people_apart |
| M11 | rls | any member of an organisation writes its teams | caught by test_A_07_the_database_itself_keeps_people_apart |
| M12 | approvals | the database lets a person approve their own change | caught by test_A_07_the_database_itself_holds_the_rules_for_approvals |
| M13 | approvals | the database counts one approval as two | caught by test_A_07_the_database_itself_holds_the_rules_for_approvals |
| M14 | approvals | the database takes an emergency with no reason | caught by test_A_07_the_database_itself_holds_the_rules_for_approvals |
| M15 | approvals | the database decides a fix a second time | caught by test_A_07_the_database_itself_holds_the_rules_for_approvals |
| M16 | approvals | an account without environment counts as development | caught by test_22_02_environments_and_everything_unsaid_is_production |
| M17 | approvals | a frozen time is not frozen | caught by test_22_08_rules_for_approvals_per_environment |
| M18 | approvals | a scan of ten days ago counts as new | caught by test_A_07_an_old_scan_is_not_a_fresh_one |
| M19 | approvals | what a request says makes the environment weaker | caught by test_22_02_environments_and_everything_unsaid_is_production |
| M20 | approvals | asked changes do not stop an approval | caught by test_A_07_asked_changes_and_ended_approvals_count |
| M21 | approvals | an ended approval still counts | caught by test_A_07_asked_changes_and_ended_approvals_count |
| M22 | approvals | a new version keeps the old approvals | caught by test_22_09_changes_passing_on_and_the_author |
| M23 | approvals | a check that did not pass can be registered | caught by test_22_11_the_emergency_path |
| M24 | approvals | a database is approved automatically | caught by test_22_10_automatic_approval_only_for_small_changes |
| M25 | limits | one request more than the limit of AI | caught by test_21_13_limits_and_use |
| M26 | limits | the money limit of AI forgets the new request | caught by test_A_07_the_money_limit_counts_the_new_request |
| M27 | limits | no rate limit | caught by test_rate_limit_returns_429_with_retry_after |
| M28 | limits | a request of any size is read | caught by test_A_07_an_expired_token_and_a_large_body_without_a_length |
| M29 | secrets | texts are stored without hiding secrets | caught by test_A_07_secrets_and_account_numbers_are_not_kept |
| M30 | secrets | account numbers stay in stored texts | caught by test_A_07_secrets_and_account_numbers_are_not_kept |
| M31 | secrets | a revoked token still works | caught by test_auth_rejects_missing_expired_revoked_and_bad_token |
| M32 | secrets | an expired token still works | caught by test_A_07_an_expired_token_and_a_large_body_without_a_length |
| M33 | money | a resource without a price costs nothing and nobody says it | caught by test_A_07_money_without_a_price_or_a_whole_day_is_at_least |
| M34 | money | money of a day is not marked as at least | caught by test_A_07_money_without_a_price_or_a_whole_day_is_at_least |
| M35 | money | AI costs a thousandth of its price | caught by test_21_13_limits_and_use |
<!-- end of results -->

## The list

```json
[
 {
  "id": "M01",
  "area": "rights",
  "what": "a viewer may write",
  "file": "src/cloudspartanx_api/auth.py",
  "before": "\"write_ops\": frozenset({\"owner\", \"approver\", \"engineer\", \"automation\"}),",
  "after": "\"write_ops\": frozenset({\"owner\", \"approver\", \"engineer\", \"automation\", \"viewer\"}),",
  "tests": [
   "tests/api/test_day_22.py::test_22_03_every_route_against_the_table_written_by_hand"
  ]
 },
 {
  "id": "M02",
  "area": "rights",
  "what": "an engineer may approve",
  "file": "src/cloudspartanx_api/auth.py",
  "before": "\"decide\": frozenset({\"owner\", \"approver\"}),",
  "after": "\"decide\": frozenset({\"owner\", \"approver\", \"engineer\"}),",
  "tests": [
   "tests/api/test_day_22.py::test_22_03_every_route_against_the_table_written_by_hand"
  ]
 },
 {
  "id": "M03",
  "area": "rights",
  "what": "an approver may administer a project",
  "file": "src/cloudspartanx_api/auth.py",
  "before": "\"admin\": frozenset({\"owner\"}),",
  "after": "\"admin\": frozenset({\"owner\", \"approver\"}),",
  "tests": [
   "tests/api/test_day_22.py::test_22_03_every_route_against_the_table_written_by_hand"
  ]
 },
 {
  "id": "M04",
  "area": "rights",
  "what": "a viewer may read the audit",
  "file": "src/cloudspartanx_api/auth.py",
  "before": "\"audit\": frozenset({\"owner\", \"approver\", \"auditor\"}),",
  "after": "\"audit\": frozenset({\"owner\", \"approver\", \"auditor\", \"viewer\"}),",
  "tests": [
   "tests/api/test_day_22.py::test_22_03_every_route_against_the_table_written_by_hand"
  ]
 },
 {
  "id": "M05",
  "area": "rights",
  "what": "the right of a route is not asked",
  "file": "src/cloudspartanx_api/app.py",
  "before": "if not can_perform(principal, roles, action=action, project_id=project_id):",
  "after": "if False:",
  "tests": [
   "tests/api/test_day_22.py::test_22_03_every_route_against_the_table_written_by_hand"
  ]
 },
 {
  "id": "M06",
  "area": "rights",
  "what": "a token of one project opens another",
  "file": "src/cloudspartanx_api/app.py",
  "before": "if principal.scoped_project_id is not None and principal.scoped_project_id != project_id:",
  "after": "if False:",
  "tests": [
   "tests/api/test_api_phase6.py::test_tokens_create_list_revoke_and_scope_limits",
   "tests/api/test_day_22.py::test_22_12_tokens_for_programs"
  ]
 },
 {
  "id": "M07",
  "area": "rls",
  "what": "any member writes the rules for approvals",
  "file": "src/cloudspartanx_api/migrations/versions/0008_teams_and_approvals.py",
  "before": "CREATE POLICY approval_rules_write ON approval_rules FOR ALL TO csx_api\n  USING (csx_can(project_id, 'admin')) WITH CHECK (csx_can(project_id, 'admin'));",
  "after": "CREATE POLICY approval_rules_write ON approval_rules FOR ALL TO csx_api\n  USING (csx_is_member(project_id)) WITH CHECK (csx_is_member(project_id));",
  "tests": [
   "tests/api/test_day_22.py::test_22_04_the_database_says_the_same_as_python"
  ]
 },
 {
  "id": "M08",
  "area": "rls",
  "what": "any member reads and writes invitations",
  "file": "src/cloudspartanx_api/migrations/versions/0008_teams_and_approvals.py",
  "before": "CREATE POLICY invitations_all ON invitations FOR ALL TO csx_api\n  USING (csx_can(project_id, 'admin')) WITH CHECK (csx_can(project_id, 'admin'));",
  "after": "CREATE POLICY invitations_all ON invitations FOR ALL TO csx_api\n  USING (csx_is_member(project_id)) WITH CHECK (csx_is_member(project_id));",
  "tests": [
   "tests/api/test_day2_A.py::test_A_07_the_database_itself_keeps_people_apart"
  ]
 },
 {
  "id": "M09",
  "area": "rls",
  "what": "an approval in the name of another person",
  "file": "src/cloudspartanx_api/migrations/versions/0008_teams_and_approvals.py",
  "before": "AND user_id = csx_current_user_id()\n    AND EXISTS",
  "after": "\n    AND EXISTS",
  "tests": [
   "tests/api/test_day2_A.py::test_A_07_the_database_itself_keeps_people_apart"
  ]
 },
 {
  "id": "M10",
  "area": "rls",
  "what": "the environments of every project are shown",
  "file": "src/cloudspartanx_api/migrations/versions/0008_teams_and_approvals.py",
  "before": "CREATE POLICY account_environments_select ON account_environments FOR SELECT TO csx_api\n  USING (csx_is_member(project_id));",
  "after": "CREATE POLICY account_environments_select ON account_environments FOR SELECT TO csx_api\n  USING (true);",
  "tests": [
   "tests/api/test_day2_A.py::test_A_07_the_database_itself_keeps_people_apart"
  ]
 },
 {
  "id": "M11",
  "area": "rls",
  "what": "any member of an organisation writes its teams",
  "file": "src/cloudspartanx_api/migrations/versions/0008_teams_and_approvals.py",
  "before": "CREATE POLICY teams_write ON teams FOR ALL TO csx_api\n  USING (csx_org_admin(organisation_id)) WITH CHECK (csx_org_admin(organisation_id));",
  "after": "CREATE POLICY teams_write ON teams FOR ALL TO csx_api\n  USING (csx_org_visible(organisation_id)) WITH CHECK (csx_org_visible(organisation_id));",
  "tests": [
   "tests/api/test_day2_A.py::test_A_07_the_database_itself_keeps_people_apart"
  ]
 },
 {
  "id": "M12",
  "area": "approvals",
  "what": "the database lets a person approve their own change",
  "file": "src/cloudspartanx_api/migrations/versions/0008_teams_and_approvals.py",
  "before": "IF NEW.approver_id = NEW.created_by AND csx_member_count(NEW.project_id) > 1 THEN",
  "after": "IF false THEN",
  "tests": [
   "tests/api/test_day2_A.py::test_A_07_the_database_itself_holds_the_rules_for_approvals"
  ]
 },
 {
  "id": "M13",
  "area": "approvals",
  "what": "the database counts one approval as two",
  "file": "src/cloudspartanx_api/migrations/versions/0008_teams_and_approvals.py",
  "before": "IF v_needed > 1 AND v_given < v_needed THEN",
  "after": "IF false THEN",
  "tests": [
   "tests/api/test_day2_A.py::test_A_07_the_database_itself_holds_the_rules_for_approvals"
  ]
 },
 {
  "id": "M14",
  "area": "approvals",
  "what": "the database takes an emergency with no reason",
  "file": "src/cloudspartanx_api/migrations/versions/0008_teams_and_approvals.py",
  "before": "OR char_length(btrim(NEW.emergency_reason)) < 20 THEN",
  "after": "OR false THEN",
  "tests": [
   "tests/api/test_day2_A.py::test_A_07_the_database_itself_holds_the_rules_for_approvals"
  ]
 },
 {
  "id": "M15",
  "area": "approvals",
  "what": "the database decides a fix a second time",
  "file": "src/cloudspartanx_api/migrations/versions/0008_teams_and_approvals.py",
  "before": "OR NEW.environment IS DISTINCT FROM OLD.environment\n  ) THEN\n    RAISE EXCEPTION 'the content of a fix cannot change';\n  END IF;\n  IF TG_OP = 'UPDATE' AND NEW.state IS DISTINCT FROM OLD.state\n     AND OLD.state NOT IN ('waiting', 'approved') THEN",
  "after": "OR NEW.environment IS DISTINCT FROM OLD.environment\n  ) THEN\n    RAISE EXCEPTION 'the content of a fix cannot change';\n  END IF;\n  IF false THEN",
  "tests": [
   "tests/api/test_day2_A.py::test_A_07_the_database_itself_holds_the_rules_for_approvals"
  ]
 },
 {
  "id": "M16",
  "area": "approvals",
  "what": "an account without environment counts as development",
  "file": "src/cloudspartanx_api/governance.py",
  "before": "if found is None:\n        return \"production\"",
  "after": "if found is None:\n        return \"development\"",
  "tests": [
   "tests/api/test_day_22.py::test_22_02_environments_and_everything_unsaid_is_production"
  ]
 },
 {
  "id": "M17",
  "area": "approvals",
  "what": "a frozen time is not frozen",
  "file": "src/cloudspartanx_api/governance.py",
  "before": "        if inside:\n            return True",
  "after": "        if inside:\n            return False",
  "tests": [
   "tests/api/test_day_22.py::test_22_08_rules_for_approvals_per_environment"
  ]
 },
 {
  "id": "M18",
  "area": "approvals",
  "what": "a scan of ten days ago counts as new",
  "file": "src/cloudspartanx_api/governance.py",
  "before": "utc_now() - timedelta(hours=24), account_hash",
  "after": "utc_now() - timedelta(hours=240), account_hash",
  "tests": [
   "tests/api/test_day2_A.py::test_A_07_an_old_scan_is_not_a_fresh_one"
  ]
 },
 {
  "id": "M19",
  "area": "approvals",
  "what": "what a request says makes the environment weaker",
  "file": "src/cloudspartanx_api/governance.py",
  "before": "return max(first, second, key=ENVIRONMENTS.index)",
  "after": "return min(first, second, key=ENVIRONMENTS.index)",
  "tests": [
   "tests/api/test_day_22.py::test_22_02_environments_and_everything_unsaid_is_production"
  ]
 },
 {
  "id": "M20",
  "area": "approvals",
  "what": "asked changes do not stop an approval",
  "file": "src/cloudspartanx_api/fix_routes.py",
  "before": "raise ApiError(409, \"changes_asked\", \"Conflict\", \"Somebody asked for changes.\")",
  "after": "pass",
  "tests": [
   "tests/api/test_day2_A.py::test_A_07_asked_changes_and_ended_approvals_count"
  ]
 },
 {
  "id": "M21",
  "area": "approvals",
  "what": "an ended approval still counts",
  "file": "src/cloudspartanx_api/governance.py",
  "before": "WHERE a.fix_id = %s AND NOT a.ended",
  "after": "WHERE a.fix_id = %s",
  "tests": [
   "tests/api/test_day2_A.py::test_A_07_asked_changes_and_ended_approvals_count"
  ]
 },
 {
  "id": "M22",
  "area": "approvals",
  "what": "a new version keeps the old approvals",
  "file": "src/cloudspartanx_api/fix_routes.py",
  "before": "UPDATE fix_approvals SET ended = true WHERE NOT ended AND fix_id IN (\n                  SELECT id FROM fixes WHERE project_id = %s AND resource = %s",
  "after": "UPDATE fix_approvals SET ended = true WHERE false AND fix_id IN (\n                  SELECT id FROM fixes WHERE project_id = %s AND resource = %s",
  "tests": [
   "tests/api/test_day_22.py::test_22_09_changes_passing_on_and_the_author",
   "tests/api/test_day_22.py::test_22_08_rules_for_approvals_per_environment"
  ]
 },
 {
  "id": "M23",
  "area": "approvals",
  "what": "a check that did not pass can be registered",
  "file": "src/cloudspartanx_api/fix_routes.py",
  "before": "if run[\"status\"] != \"pass\":",
  "after": "if False:",
  "tests": [
   "tests/api/test_day_22.py::test_22_11_the_emergency_path"
  ]
 },
 {
  "id": "M24",
  "area": "approvals",
  "what": "a database is approved automatically",
  "file": "src/cloudspartanx_api/fix_routes.py",
  "before": "if re.search(r\"(^|\\.)aws_(db|rds|dynamodb)_\", row[\"resource\"]):",
  "after": "if False:",
  "tests": [
   "tests/api/test_day_22.py::test_22_10_automatic_approval_only_for_small_changes"
  ]
 },
 {
  "id": "M25",
  "area": "limits",
  "what": "one request more than the limit of AI",
  "file": "src/cloudspartanx_api/ai_routes.py",
  "before": "if int(used[\"requests\"]) + 1 > limit.requests_per_day:",
  "after": "if int(used[\"requests\"]) > limit.requests_per_day:",
  "tests": [
   "tests/api/test_day_21.py::test_21_13_limits_and_use"
  ]
 },
 {
  "id": "M26",
  "area": "limits",
  "what": "the money limit of AI forgets the new request",
  "file": "src/cloudspartanx_api/ai_routes.py",
  "before": "if used[\"money\"] + cost > limit.usd_per_day:",
  "after": "if used[\"money\"] > limit.usd_per_day:",
  "tests": [
   "tests/api/test_day2_A.py::test_A_07_the_money_limit_counts_the_new_request"
  ]
 },
 {
  "id": "M27",
  "area": "limits",
  "what": "no rate limit",
  "file": "src/cloudspartanx_api/app.py",
  "before": "if int(row[\"count\"]) > limit:",
  "after": "if False:",
  "tests": [
   "tests/api/test_api_phase6.py::test_rate_limit_returns_429_with_retry_after"
  ]
 },
 {
  "id": "M28",
  "area": "limits",
  "what": "a request of any size is read",
  "file": "src/cloudspartanx_api/app.py",
  "before": "if total > max_bytes:",
  "after": "if False:",
  "tests": [
   "tests/api/test_day2_A.py::test_A_07_an_expired_token_and_a_large_body_without_a_length"
  ]
 },
 {
  "id": "M29",
  "area": "secrets",
  "what": "texts are stored without hiding secrets",
  "file": "src/cloudspartanx_api/schemas.py",
  "before": "redacted = Redactor().redact(value).payload",
  "after": "redacted = value",
  "tests": [
   "tests/api/test_day2_A.py::test_A_07_secrets_and_account_numbers_are_not_kept"
  ]
 },
 {
  "id": "M30",
  "area": "secrets",
  "what": "account numbers stay in stored texts",
  "file": "src/cloudspartanx_api/schemas.py",
  "before": "return _EMAIL_RE.sub(\"<email>\", _ACCOUNT_RE.sub(\"<account>\", text))",
  "after": "return _EMAIL_RE.sub(\"<email>\", text)",
  "tests": [
   "tests/api/test_day2_A.py::test_A_07_secrets_and_account_numbers_are_not_kept"
  ]
 },
 {
  "id": "M31",
  "area": "secrets",
  "what": "a revoked token still works",
  "file": "src/cloudspartanx_api/app.py",
  "before": "or row[\"revoked_at\"] is not None",
  "after": "or False",
  "tests": [
   "tests/api/test_api_phase6.py::test_auth_rejects_missing_expired_revoked_and_bad_token"
  ]
 },
 {
  "id": "M32",
  "area": "secrets",
  "what": "an expired token still works",
  "file": "src/cloudspartanx_api/app.py",
  "before": "or row[\"expires_at\"] <= datetime.now(UTC)\n            ):",
  "after": "\n            ):",
  "tests": [
   "tests/api/test_day2_A.py::test_A_07_an_expired_token_and_a_large_body_without_a_length"
  ]
 },
 {
  "id": "M33",
  "area": "money",
  "what": "a resource without a price costs nothing and nobody says it",
  "file": "src/cloudspartanx/money_history.py",
  "before": "use.unknown = True\n                continue",
  "after": "continue",
  "tests": [
   "tests/api/test_day2_A.py::test_A_07_money_without_a_price_or_a_whole_day_is_at_least"
  ]
 },
 {
  "id": "M34",
  "area": "money",
  "what": "money of a day is not marked as at least",
  "file": "src/cloudspartanx/money_history.py",
  "before": "at_least = not complete or any(u.unknown for u in used.values())",
  "after": "at_least = False",
  "tests": [
   "tests/api/test_day2_A.py::test_A_07_money_without_a_price_or_a_whole_day_is_at_least"
  ]
 },
 {
  "id": "M35",
  "area": "money",
  "what": "AI costs a thousandth of its price",
  "file": "src/cloudspartanx_api/ai_config.py",
  "before": "return (price[0] * tokens_in + price[1] * tokens_out) / Decimal(1000)",
  "after": "return (price[0] * tokens_in + price[1] * tokens_out) / Decimal(1000000)",
  "tests": [
   "tests/api/test_day_21.py::test_21_13_limits_and_use"
  ]
 }
]
```
