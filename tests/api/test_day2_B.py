"""Second day, phase B: ready to run on servers."""

import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import urllib.request
import uuid
from pathlib import Path

import psycopg
import pytest
from psycopg.rows import dict_row
from test_day_24 import (
    _connect,
    _deliveries,
    _finding,
    _hook,
    _ok,
    _project,
    _scan,
    _send,
    fake,  # noqa: F401
)
from test_day_26 import Programs

from cloudspartanx.webhook import sign_webhook_payload
from cloudspartanx_api.admin import create_user as admin_user
from cloudspartanx_api.admin import main as admin
from cloudspartanx_api.ops import write_settings as ops_write
from cloudspartanx_api.sender import SenderSettings, send_next

ROOT = Path(__file__).resolve().parents[2]
MIGRATIONS = "src/cloudspartanx_api/migrations/versions"
sys.path.insert(0, str(ROOT / "tools"))

import local_db  # noqa: E402
import runbook  # noqa: E402
from kind_check import send_checks, stream  # noqa: E402
from migration_check import main as migration_check  # noqa: E402
from platform_review import main as platform_review  # noqa: E402
from platform_review import review  # noqa: E402
from release import IMAGE  # noqa: E402
from release import main as release  # noqa: E402

# Made in the test, so no key is written down anywhere.
PASSWORD = uuid.uuid4().hex
HOOK_KEY = uuid.uuid4().hex


def _database(role="csx_api", host="db.acme.io", password=PASSWORD, tail="?sslmode=require"):
    return f"postgresql://{role}:{password}@{host}:5432/csx{tail}"


GOOD = {
    "CSX_ENVIRONMENT": "production",
    "CSX_DATABASE_URL": _database(),
    "CSX_PUBLIC_URL": "https://api.acme.io",
    "CSX_CORS_ORIGINS": "https://app.acme.io",
}


def _settings(monkeypatch, values):
    for name in [n for n in os.environ if n.startswith("CSX_") and n != "CSX_TEST_DATABASE_URL"]:
        monkeypatch.delenv(name)
    for name, value in values.items():
        monkeypatch.setenv(name, value)


def _found(capsys, *words):
    capsys.readouterr()
    code = admin(["check-config", *words])
    said = capsys.readouterr().out
    rows = [tuple(line.split(": ")[:3]) for line in said.splitlines() if line.count(": ") >= 3]
    return code, sorted(rows), said


def test_B_01_check_config_says_what_is_missing_wrong_or_dangerous(api, capsys, monkeypatch):
    _, token = api.user("Cora Config")
    _settings(monkeypatch, GOOD)
    code, rows, said = _found(capsys, "--program", "api")
    assert (code, rows) == (0, []), said

    bad = {
        "CSX_ENVIRONMENT": "production",
        "CSX_DATABASE_URL": _database("postgres", "127.0.0.1", "changeme", ""),
        "CSX_CORS_ORIGINS": "*,http://localhost:3000",
        "CSX_SENDER_ALLOW_LOCAL": "1",
        "CSX_APPROVAL_DAYS": "ninety",
    }
    _settings(monkeypatch, bad)
    code, rows, said = _found(capsys, "--program", "api")
    assert code == 1
    assert rows == sorted(
        [
            ("api", "dangerous", "CSX_DATABASE_URL"),  # on this computer
            ("api", "missing", "CSX_DATABASE_URL"),  # no TLS
            ("api", "dangerous", "CSX_DATABASE_URL"),  # the owner of the database
            ("api", "dangerous", "CSX_DATABASE_URL"),  # a password of a test
            ("api", "dangerous", "CSX_CORS_ORIGINS"),  # open to every website
            ("api", "dangerous", "CSX_CORS_ORIGINS"),  # without TLS
            ("api", "dangerous", "CSX_CORS_ORIGINS"),  # this computer
            ("api", "missing", "CSX_PUBLIC_URL"),
            ("api", "dangerous", "CSX_SENDER_ALLOW_LOCAL"),
            ("api", "wrong", "CSX_APPROVAL_DAYS"),
        ]
    ), said
    assert "changeme" not in said and "ninety" not in said, "a value is shown"

    # Without --program every program is looked at. The key of the webhook is a short one.
    _settings(
        monkeypatch,
        GOOD | {"CSX_WEBHOOK_URL": "https://hooks.acme.io/x", "CSX_WEBHOOK_SECRET": HOOK_KEY[:8]},
    )
    code, rows, said = _found(capsys)
    assert code == 1 and rows == [("sender", "wrong", "CSX_WEBHOOK_SECRET")], said
    assert HOOK_KEY[:8] not in said and PASSWORD not in said

    # Each program has its own database role.
    _settings(monkeypatch, GOOD)
    code, rows, said = _found(capsys, "--program", "worker")
    assert code == 1 and rows == [("worker", "wrong", "CSX_DATABASE_URL")], said

    # On a developer's computer the same local things are fine.
    _settings(monkeypatch, {"CSX_DATABASE_URL": _database("csx_api", "127.0.0.1", "x", "")})
    assert _found(capsys, "--program", "api")[:2] == (0, [])
    _settings(monkeypatch, GOOD | {"CSX_ENVIRONMENT": "prod"})
    code, rows, said = _found(capsys, "--program", "api")
    assert ("api", "wrong", "CSX_ENVIRONMENT") in rows and code == 1, said
    assert api(token, "GET", "/v1/me")[0] == 200


def test_B_01_each_program_checks_itself_at_the_start(api):
    _, token = api.user("Stan Start")
    modules = {
        "api": ["-c", "import cloudspartanx_api.app"],
        "worker": ["-m", "cloudspartanx_api.worker"],
        "sender": ["-m", "cloudspartanx_api.sender"],
        "ai_worker": ["-m", "cloudspartanx_api.ai_worker"],
    }
    roles = {
        "api": "csx_api",
        "worker": "csx_worker",
        "sender": "csx_sender",
        "ai_worker": "csx_ai",
    }
    clean = {k: v for k, v in os.environ.items() if not k.startswith("CSX_")}
    for program, words in modules.items():
        url = _database(roles[program], "127.0.0.1")
        env = clean | {"CSX_ENVIRONMENT": "production", "CSX_DATABASE_URL": url}
        done = subprocess.run(
            [sys.executable, *words],
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        said = done.stdout + done.stderr
        assert done.returncode != 0 and f"{program} does not start" in said, (program, said[-800:])
        assert f"{program}: dangerous: CSX_DATABASE_URL: " in said, (program, said[-800:])
        assert PASSWORD not in said
    assert api(token, "GET", "/v1/me")[0] == 200


def _rendered(csx, stage):
    code, text = csx("stages", "show", stage, "--root", str(ROOT / "deploy" / "kubernetes"))
    assert code == 0, text
    objects = json.loads(text)["items"]
    return {(o["kind"], o["metadata"]["name"]): o for o in objects}


def _pods(objects):
    for (kind, name), o in objects.items():
        if kind in ("Deployment", "Job"):
            yield name, o["spec"]["template"]


def test_B_02_kubernetes_files_give_no_extra_rights_and_hold_no_secret(csx):
    objects = _rendered(csx, "production")
    code, shown = csx("stages", "show", "production", "--root", ROOT / "deploy" / "kubernetes")
    assert code == 0 and len(json.loads(shown)["items"]) == len(objects), shown[:300]
    assert sorted(name for name, _ in _pods(objects)) == [
        "cloudspartanx-ai-worker",
        "cloudspartanx-api",
        "cloudspartanx-migrate",
        "cloudspartanx-sender",
        "cloudspartanx-worker",
    ]
    assert objects[("Deployment", "cloudspartanx-ai-worker")]["spec"]["replicas"] == 0
    for name, pod in _pods(objects):
        spec = pod["spec"]
        assert spec["automountServiceAccountToken"] is False, name
        assert spec["securityContext"]["runAsNonRoot"] is True, name
        assert spec["securityContext"]["runAsUser"] == 10001, name
        assert spec["securityContext"]["seccompProfile"] == {"type": "RuntimeDefault"}, name
        for box in spec["containers"]:
            locked = box["securityContext"]
            assert locked["readOnlyRootFilesystem"] is True, name
            assert locked["allowPrivilegeEscalation"] is False, name
            assert locked["capabilities"] == {"drop": ["ALL"]}, name
            limits, asked = box["resources"]["limits"], box["resources"]["requests"]
            assert {"cpu", "memory"} <= set(limits) and {"cpu", "memory"} <= set(asked), name
            if name != "cloudspartanx-migrate":  # a step that ends has no health check
                assert box["livenessProbe"] and box["readinessProbe"], name
            # A secret is named, never written down.
            for value in box.get("env", []):
                if any(w in value["name"] for w in ("URL", "PASSWORD", "SECRET", "KEY")):
                    assert set(value) == {"name", "valueFrom"}, (name, value["name"])
    assert not [k for k, _ in objects if k == "Secret"]
    # Nothing gets in or out unless a rule says so, and each program has its rule.
    rules = {n: o["spec"] for (k, n), o in objects.items() if k == "NetworkPolicy"}
    closed = rules.pop("deny-all")
    assert closed == {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]}
    covered = {r["podSelector"]["matchLabels"]["app"] for r in rules.values()}
    assert covered == {name for name, _ in _pods(objects)}
    for name, rule in rules.items():
        ports = sorted({p["port"] for e in rule.get("egress", []) for p in e["ports"]})
        wanted = {"api": [53, 443, 5432], "sender": [53, 443, 5432]}
        assert ports == wanted.get(name, [53, 5432]), name
        assert ("ingress" in rule) == (name == "api"), name


def test_B_03_a_command_shows_how_the_stages_differ(csx):
    root = str(ROOT / "deploy" / "kubernetes")
    code, text = csx("stages", "diff", "test", "production", "--root", root)
    assert code == 0, text
    lines = text.splitlines()
    assert 'ConfigMap/cloudspartanx-settings data.CSX_ENVIRONMENT: "test" -> "production"' in lines
    assert "Deployment/cloudspartanx-api spec.replicas: 1 -> 3" in lines
    # Both stages are the same files with small changes: nothing exists in only one of them.
    assert "only in" not in text and len(lines) < 15, text
    same_code, same = csx("stages", "diff", "test", "test", "--root", root)
    assert (same_code, same.strip()) == (0, "No difference between test and test.")
    production = _rendered(csx, "production")[("ConfigMap", "cloudspartanx-settings")]["data"]
    assert production["CSX_ENVIRONMENT"] == "production"
    bad, said = csx("stages", "show", "live", "--root", root)
    assert bad == 3 and "Next: choose one of: production, test" in said


def test_B_02_the_migration_step_brings_the_database_up_and_lets_programs_sign_in(
    api, capsys, monkeypatch
):
    owner = api.owner_url
    _settings(monkeypatch, {"CSX_MIGRATION_DATABASE_URL": owner})
    assert admin(["migrate"]) == 1  # without the passwords of the roles it does nothing
    assert "CSX_DB_API_PASSWORD" in capsys.readouterr().err
    words = {role: uuid.uuid4().hex for role in ("API", "WORKER")}
    for name, word in words.items():
        monkeypatch.setenv(f"CSX_DB_{name}_PASSWORD", word)
    assert admin(["migrate"]) == 0, capsys.readouterr().err
    said = capsys.readouterr().out
    assert "up to date" in said and not any(w in said for w in words.values())
    place = owner.split("@", 1)[1]
    with psycopg.connect(f"postgresql://csx_worker:{words['WORKER']}@{place}") as conn:
        assert conn.execute("SELECT current_user").fetchone()[0] == "csx_worker"
    # The step changed the passwords. Put back the ones the test's own API signs in with.
    for role in ("csx_api", "csx_worker"):
        api.role_url(role)
    _, token = api.user("Mia Migration")
    assert api(token, "GET", "/v1/me")[0] == 200


def test_B_04_one_api_program_ends_hard_and_no_request_is_lost(api, tmp_path):
    """The same steps that the GitHub job runs in kind, here with two real API processes."""
    _, token = api.user("Kim Kind")
    pid = api.project(token)
    copies = []
    for name in ("one", "two"):
        (tmp_path / name).mkdir()
        copies.append(Programs(api, tmp_path / name))
    try:
        for copy in copies:
            copy.start("api")
        copies[0].start("worker")
        assert send_checks(copies[1].url, token, pid) == {"safe": "PASS", "dangerous": "BLOCK"}
        status, runs = api(token, "GET", f"/v1/projects/{pid}/runs")
        assert status == 200 and len(runs["items"]) == 2, runs
        addresses = [copy.url for copy in copies]
        ended = []

        def end_one_hard():
            process = copies[0].running["api"][0]
            process.kill()
            process.wait(10)
            ended.append(process.returncode)

        told = stream(addresses, token, f"/v1/projects/{pid}", 30, 0.05, at_half=end_one_hard)
        assert ended and ended[0] != 0
        assert (told["asked"], told["answered"], told["lost"]) == (30, 30, 0), told
        assert told["again"] >= 1, "no request ever met the ended program"
        # The count is honest: with nobody there, every request is lost.
        gone = stream(["http://127.0.0.1:9"], token, "/v1/me", 3, 0, tries=2)
        assert (gone["answered"], gone["lost"]) == (0, 3), gone
    finally:
        for copy in copies:
            copy.stop()
    job = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "python tools/kind_check.py" in job and "kindest/node:" in job and "@sha256:" in job
    assert "sha256sum -c" in job, "the kind program is not checked"


def _git(*args):
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, check=True).stdout


def _older_source(commit, folder):
    """The program as it was at that commit, in its own folder."""
    folder.mkdir()
    with tarfile.open(fileobj=io.BytesIO(_git("archive", "--format=tar", commit, "src"))) as tar:
        tar.extractall(folder, filter="data")
    return folder / "src"


def _ask(url, token, body=None):
    request = urllib.request.Request(
        url,
        data=None if body is None else json.dumps(body).encode(),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(request, timeout=10) as answer:
        return json.load(answer)


def test_B_05_the_version_before_works_on_the_new_database(api, tmp_path, capsys):
    _, token = api.user("Uma Update")
    added = _git("log", "--diff-filter=A", "-1", "--format=%H", "--", MIGRATIONS).decode()
    before = {
        # The commit before today's, and the program as it was before the newest migration.
        "previous": _git("rev-list", "--no-merges", "-n", "2", "HEAD").decode().split()[-1],
        "no-migration": _git("rev-parse", added.strip() + "^").decode().strip(),
    }
    (tmp_path / "new").mkdir()
    new = Programs(api, tmp_path / "new")
    try:
        new.start("api")
        new.start("worker")
        for name, commit in before.items():
            source = _older_source(commit, tmp_path / name)
            where = subprocess.run(
                [sys.executable, "-c", "import cloudspartanx_api as a; print(a.__file__)"],
                env={**os.environ, "PYTHONPATH": str(source)},
                capture_output=True,
                text=True,
                cwd=tmp_path,
            ).stdout.strip()
            assert Path(where).is_relative_to(source), f"the old program was not used: {where}"
            old = Programs(api, tmp_path / name)
            try:
                old.start("api", PYTHONPATH=str(source))
                made = _ask(f"{old.url}/v1/projects", token, {"name": f"made by {name}"})
                # Written by the old program, read by the new one, and the other way round.
                names = [p["name"] for p in _ask(f"{new.url}/v1/projects", token)["items"]]
                assert f"made by {name}" in names
                pid = made["id"]
                wanted = {"safe": "PASS", "dangerous": "BLOCK"}
                assert send_checks(old.url, token, pid) == wanted, name
                assert send_checks(new.url, token, pid) == wanted, name
                runs = _ask(f"{old.url}/v1/projects/{pid}/runs", token)["items"]
                assert len(runs) == 4, runs
            finally:
                old.stop()
    finally:
        new.stop()
    status, seen = api(token, "GET", "/v1/projects")
    made = sorted(p["name"] for p in seen["items"])
    assert status == 200 and made == ["made by no-migration", "made by previous"], seen

    # CI refuses a migration that would break this.
    capsys.readouterr()
    assert migration_check([]) == 0, capsys.readouterr().out
    capsys.readouterr()
    breaking = tmp_path / "breaking"
    breaking.mkdir()
    (breaking / "0001_x.py").write_text(
        'from alembic import op\nUP_SQL = """\nALTER TABLE projects RENAME COLUMN name TO title;\n'
        'ALTER TABLE jobs ADD COLUMN who text NOT NULL;\n"""\n'
        "def upgrade():\n    op.execute(UP_SQL)\n"
        '    op.execute("DROP TABLE runs")\n',
        encoding="utf-8",
    )
    assert migration_check(["--dir", str(breaking)]) == 1
    told = capsys.readouterr().out
    for words in ("a new name", "a required column without a default", "takes away a table"):
        assert words in told, told
    (breaking / "0001_x.py").write_text(
        'from alembic import op\ndef upgrade():\n    op.execute("ALTER TABLE jobs ADD COLUMN '
        'n integer NOT NULL DEFAULT 0")\n'
        'def downgrade():\n    op.execute("ALTER TABLE jobs DROP COLUMN n")\n',
        encoding="utf-8",
    )
    assert migration_check(["--dir", str(breaking)]) == 0, capsys.readouterr().out
    # A stricter rule breaks the writes of the version before just as well.
    (breaking / "0001_x.py").write_text(
        'from alembic import op\ndef upgrade():\n    op.execute("ALTER TABLE jobs ADD CONSTRAINT c '
        'CHECK (true)")\n    op.execute("CREATE UNIQUE INDEX i ON jobs (kind)")\n'
        '    op.execute("ALTER TABLE jobs ALTER COLUMN kind DROP DEFAULT")\n',
        encoding="utf-8",
    )
    assert migration_check(["--dir", str(breaking)]) == 1
    told = capsys.readouterr().out
    for words in ("old writes may break", "a unique index", "takes away a default"):
        assert words in told, told
    job = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "python tools/migration_check.py" in job


TERRAFORM = ROOT / "deploy" / "terraform"


def _terraform(folder, *args):
    program = shutil.which("terraform")
    assert program, "the terraform program is needed for this test"
    ran = subprocess.run([program, *args], cwd=folder, capture_output=True, text=True)
    return ran.returncode, ran.stdout + ran.stderr


def test_B_06_the_terraform_code_of_the_platform_is_sound(csx, tmp_path):
    files = sorted(TERRAFORM.glob("*.tf"))
    assert files, "deploy/terraform has no code"
    code = "\n".join(path.read_text(encoding="utf-8") for path in files)
    assert _terraform(TERRAFORM, "fmt", "-check", "-diff") == (0, "")
    # In a copy, so nothing Terraform writes lands in the repository.
    copy = tmp_path / "copy"
    copy.mkdir()
    for path in [*files, TERRAFORM / ".terraform.lock.hcl"]:
        shutil.copy(path, copy)
    status, told = _terraform(copy, "init", "-backend=false", "-input=false", "-lockfile=readonly")
    assert status == 0, told
    status, told = _terraform(copy, "validate", "-no-color")
    assert status == 0 and "Success" in told and "Warning" not in told, told
    for kind in (
        "aws_vpc",  # network
        "aws_eks_cluster",  # containers
        "aws_db_instance",
        "aws_secretsmanager_secret",
        "aws_cloudwatch_log_group",
    ):
        assert f'resource "{kind}"' in code, kind
    assert re.search(r"backup_retention_period\s*=\s*(1[4-9]|[23]\d)\b", code), "no backup"
    assert re.search(r"deletion_protection\s*=\s*true", code)
    assert re.search(r"publicly_accessible\s*=\s*false", code)
    # Least rights, no secret in the code, no account number and no state.
    assert "AdministratorAccess" not in code and "FullAccess" not in code
    assert "aws_secretsmanager_secret_version" not in code
    assert not re.search(r"^\s*(password|secret_string)\s*=", code, flags=re.M)
    assert not re.search(r"(?<![\w.])\d{12}(?![\w.])", code), "a number like an account number"
    assert not list(TERRAFORM.rglob("*.tfstate*"))
    # Nothing in the product starts it.
    started = re.compile(r"terraform[\"', ]+(apply|destroy|plan)\b")
    for path in [*(ROOT / "src").rglob("*.py"), *(ROOT / ".github").rglob("*.yml")]:
        text = path.read_text(encoding="utf-8")
        assert "deploy/terraform" not in text or not started.search(text), path
    # The product itself reads the code: the same code twice takes nothing away.
    status, told = csx("check", "--old", TERRAFORM, "--new", TERRAFORM)
    assert "Traceback" not in told and "BLOCK" not in told, told


def test_B_07_our_check_and_guardian_look_at_the_platform_code(csx, tmp_path):
    found, wrong = review(TERRAFORM)
    assert wrong == [], wrong
    assert found["check"] and found["guardian"], "nothing was looked at"
    beside = TERRAFORM.with_name("terraform.review.json")
    listed = json.loads(beside.read_text(encoding="utf-8"))["accepted"]
    assert all(len(entry["why"]) > 20 for entry in listed)
    # A public database, and no backups: both are named, and neither is in the list.
    worse = tmp_path / "terraform"
    shutil.copytree(TERRAFORM, worse, ignore=shutil.ignore_patterns(".terraform"))
    shutil.copy(beside, tmp_path / "terraform.review.json")
    database = (worse / "database.tf").read_text(encoding="utf-8")
    database, one = re.subn(r"(publicly_accessible\s*=\s*)false", r"\g<1>true", database)
    database, two = re.subn(r"(backup_retention_period\s*=\s*)14", r"\g<1>0", database)
    assert (one, two) == (1, 1)
    (worse / "database.tf").write_text(database, encoding="utf-8")
    assert platform_review(["--folder", str(worse)]) == 1
    _, wrong = review(worse)
    assert (
        "guardian: not in the list: RDS_PUBLICLY_ACCESSIBLE: aws_db_instance.this" in wrong
    ), wrong
    assert "guardian: not in the list: RDS_NO_BACKUPS: aws_db_instance.this" in wrong, wrong
    # The month by hand, from the saved prices of ap-south-1, 730 hours. test: two nodes
    # 2*730*0.0448 = 65.408, disks 80*0.0912 = 7.296, NAT 730*0.056 = 40.88, address
    # 730*0.005 = 3.65, database 730*0.042 = 30.66, storage 20*0.131 = 2.62: 150.514.
    # production has the database in two zones (61.32 and 5.24): 183.794.
    readme = (TERRAFORM / "README.md").read_text(encoding="utf-8")
    assert "| **150.51** | **183.79** |" in readme
    for missing in ("EKS cluster", "traffic", "backups", "taxes"):
        assert missing in readme.split("**The real bill is higher.**")[1], missing
    status, told = csx("cost", "--code", TERRAFORM)
    assert status == 0 and "No price for" in told and "aws_eks_cluster.this" in told, told
    job = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "python tools/platform_review.py" in job


def test_B_08_a_release_is_started_by_hand_and_a_pull_request_publishes_nothing(
    csx, tmp_path, capsys
):
    workflow = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    triggers = workflow.split("\non:\n")[1].split("\npermissions:")[0]
    assert "workflow_dispatch:" in triggers
    assert not re.search(r"^  (push|pull_request|schedule|release)\b", triggers, flags=re.M)
    # GitHub's own identity signs: no saved key, and every action is pinned by its commit.
    assert set(re.findall(r"secrets\.(\w+)", workflow)) == {"GITHUB_TOKEN"}
    used = re.findall(r"uses: (\S+)", workflow)
    assert used and all(re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", name) for name in used), used
    for needed in ("attest-build-provenance@", "attest-sbom@", "id-token: write"):
        assert needed in workflow, needed
    # A pull request runs the same build, and nothing that publishes.
    checked = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "python3 tools/release.py build --version 0.0.0-check" in checked
    for publishing in ("docker push", "docker login", "attest-", "packages: write"):
        assert publishing not in checked, publishing
    # The list names the digest of every list of parts, and no list means no release.
    parts = tmp_path / "dist"
    parts.mkdir()
    capsys.readouterr()
    assert release(["manifest", "--version", "1.2.3", "--out", str(parts)]) == 1
    assert "no list of parts" in capsys.readouterr().out
    (parts / "python.cdx.json").write_bytes(b'{"bomFormat": "CycloneDX"}\n')
    assert release(["manifest", "--version", "1.2.3", "--out", str(parts)]) == 0
    told = json.loads((parts / "release.json").read_text(encoding="utf-8"))
    expected = hashlib.sha256(b'{"bomFormat": "CycloneDX"}\n').hexdigest()
    assert told["lists_of_parts"] == {"python.cdx.json": expected}
    assert told["commit"] == _git("rev-parse", "HEAD").decode().strip()
    assert release(["build", "--version", "1.2.3; docker push x"]) == 2
    # The image that is released is the one the Kubernetes files run.
    status, stage = csx("stages", "show", "production", "--root", ROOT / "deploy" / "kubernetes")
    assert status == 0 and f'"image": "{IMAGE}"' in stage, stage[:500]


def _on(url, query, values=()):
    with psycopg.connect(url, autocommit=True, row_factory=dict_row) as conn:
        done = conn.execute(query, values)
        return done.fetchall() if done.description else []


def test_B_09_each_command_has_a_trial_says_what_it_did_and_is_audited(
    csx, monkeypatch, tmp_path, capsys
):
    # A PostgreSQL of its own, whose pg_dump is of the same version.
    server = local_db.start("ops")
    monkeypatch.setenv("CSX_PG_BIN", str(local_db._bin()))
    names = [f"ops_{uuid.uuid4().hex[:12]}" for _ in range(2)]
    for name in names:
        _on(server, f"CREATE DATABASE {name}")
    url, other = (server.rsplit("/", 1)[0] + "/" + name for name in names)
    env = tmp_path / ".env"
    env.write_text("# keep me\nCSX_DB_API_PASSWORD=old\nOTHER=1\n", encoding="utf-8")
    saved = tmp_path / "csx.dump"

    def run(*args, at=url):
        capsys.readouterr()
        status = admin([*map(str, args), "--database-url", at])
        out = capsys.readouterr()
        return status, out.out + out.err

    def audit(at=url):
        rows = _on(at, "SELECT action FROM audit_events WHERE project_id IS NULL ORDER BY seq")
        return [r["action"] for r in rows]

    def state():
        return (
            audit(),
            env.read_bytes(),
            saved.exists(),
            _on(url, "SELECT rolpassword FROM pg_authid WHERE rolname = 'csx_api'"),
            _on(url, "SELECT count(*) AS n FROM api_tokens WHERE revoked_at IS NULL"),
            _on(url, "SELECT count(*) AS n FROM outgoing_stop"),
        )

    try:
        monkeypatch.setenv("CSX_MIGRATION_DATABASE_URL", url)
        monkeypatch.setenv("CSX_DB_API_PASSWORD", uuid.uuid4().hex)
        monkeypatch.setenv("CSX_DB_WORKER_PASSWORD", uuid.uuid4().hex)
        assert admin(["migrate"]) == 0
        assert run("create-user", "--name", "Olga Operator")[0] == 0
        before = state()
        commands = (
            ("backup", saved),
            ("new-db-password", "--role", "api", "--env-file", env),
            ("new-keys", "--env-file", env),
            ("end-sessions",),
            ("stop-messages",),
        )
        for command in commands:
            status, told = run(*command, "--trial")
            assert status == 0 and told.startswith("Trial: would "), (command, told)
            assert "Nothing was changed." in told
        assert state() == before, "a trial changed something"
        for command, said in zip(
            commands,
            ("Saved ", "new password", "is written as CSX_WEBHOOK_SECRET_NEXT", "Ended", "stopped"),
            strict=True,
        ):
            status, told = run(*command)
            assert status == 0 and said in told, (command, told)
        settings = dict(
            line.split("=", 1)
            for line in env.read_text(encoding="utf-8").splitlines()
            if "=" in line
        )
        new = (settings["CSX_DB_API_PASSWORD"], settings["CSX_WEBHOOK_SECRET_NEXT"])
        assert [len(value) for value in new] == [48, 64] and settings["OTHER"] == "1"
        assert env.read_text(encoding="utf-8").startswith("# keep me\n")
        assert state()[3] != before[3], "the role still has the old password"
        assert state()[4] == [{"n": 0}] and state()[5] == [{"n": 1}]
        assert audit()[-5:] == [
            "backup.made",
            "database_password.changed",
            "keys.added",
            "sessions.ended",
            "messages.stopped",
        ]
        # No password and no key was ever shown.
        status, told = run("new-keys", "--env-file", env, "--finish")
        assert status == 0 and not any(value in told for value in new), told
        # The backup goes into an empty database, and never over data.
        status, told = run("restore", saved)
        assert status == 1 and "never writes over data" in told, told
        status, told = run("restore", saved, "--trial", at=other)
        assert status == 0 and _on(
            other, "SELECT count(*) AS n FROM pg_tables " "WHERE schemaname = 'public'"
        ) == [{"n": 0}]
        status, told = run("restore", saved, at=other)
        assert status == 0 and told.startswith("Restored "), told
        assert _on(other, "SELECT display_name FROM users") == [{"display_name": "Olga Operator"}]
        assert audit(other)[-2:] == ["backup.made", "backup.restored"]
        status, told = run("check-audit", at=other)
        assert status == 0 and "0 broken" in told, told
        assert run("backup", saved)[0] == 1, "a backup was written over"
        status, told = run("end-sessions", "--user", "nobody")
        assert status == 1 and "Next:" in told, told
    finally:
        for name in names:
            _on(server, f"DROP DATABASE IF EXISTS {name} WITH (FORCE)")
    # The same commands exist for the person who types them.
    status, told = csx("stages", "show", "test", "--root", ROOT / "deploy" / "kubernetes")
    assert status == 0 and "cloudspartanx_api.admin" in told, told[:300]


def test_B_09_keys_change_without_losing_a_message(
    api, fake, monkeypatch, tmp_path, capsys  # noqa: F811
):
    pid, owner = _project(api)
    receiver = fake()
    old, github_old = uuid.uuid4().hex + "a", uuid.uuid4().hex + "b"
    hook = _connect(
        api, monkeypatch, owner, pid, "webhook", {"url": receiver.url + "/in"}, secret=old
    )
    events = _connect(
        api,
        monkeypatch,
        owner,
        pid,
        "github_events",
        {"repository": "acme/infra"},
        secret=github_old,
    )
    env = tmp_path / "connections.env"
    env.write_text("", encoding="utf-8")
    status, listed = api(owner, "GET", f"/v1/projects/{pid}/connections")
    assert status == 200 and len(listed["items"]) == 2, listed

    def run(*args):
        capsys.readouterr()
        status = admin([*map(str, args), "--database-url", api.owner_url])
        return status, capsys.readouterr().out

    def signed(key):
        """Every message that arrived, and whether it carries a signature of this key."""
        found = []
        for _, _, headers, body in receiver.seen:
            stamp, event = headers["X-CSX-Timestamp"], headers["X-CSX-Event-Id"]
            expected = "sha256=" + sign_webhook_payload(key.encode(), stamp, event, body)
            carried = (headers.get("X-CSX-Signature"), headers.get("X-CSX-Signature-Next"))
            found.append(expected in carried)
        receiver.seen.clear()
        return found

    keys = []
    for cid in (hook["id"], events["id"]):
        status, told = run("new-keys", "--connection", cid, "--env-file", env)
        assert status == 0, told
        keys.append(env.read_text(encoding="utf-8").splitlines()[-1].split("=", 1))
    (hook_name, new), (events_name, github_new) = keys
    assert hook_name == hook["secret_variable"] + "_NEXT" and new != old
    for name, value in keys:
        monkeypatch.setenv(name, value)
    # In between: a receiver with the old key and one with the new key are both content.
    _scan(api, owner, pid, [_finding(1)])
    _send(api)
    headers = receiver.seen[0][2]
    assert "X-CSX-Signature-Next" in headers
    copy = list(receiver.seen)
    found = signed(old)
    assert found and all(found), found
    receiver.seen.extend(copy)
    found = signed(new)
    assert found and all(found), found
    # Incoming messages may be signed with either key, and with no other.
    for delivery, key in (("before", github_old), ("after", github_new), ("bad", "x" * 40)):
        assert _hook(api, events["id"], {"n": delivery}, secret=key, delivery=delivery)[0] == 202
    _send(api)
    accepted = api.sql(
        "SELECT delivery_id FROM github_deliveries WHERE connection_id = %s", (events["id"],)
    )
    assert sorted(r["delivery_id"] for r in accepted) == ["after", "before"]

    # Stopped: the message waits and nothing leaves. Started again: it goes out.
    assert run("stop-messages")[0] == 0
    try:
        _scan(api, owner, pid, [_finding(1), _finding(2)])
        _send(api)
        assert receiver.seen == []
        waiting = [d["status"] for d in _deliveries(api, owner, pid, hook["id"])]
        assert set(waiting) == {"sent", "waiting"}, waiting
        # While it waits, the change of the key is finished.
        for cid, name, value in (
            (hook["id"], hook["secret_variable"], new),
            (events["id"], events["secret_variable"], github_new),
        ):
            assert run("new-keys", "--connection", cid, "--env-file", env, "--finish")[0] == 0
            monkeypatch.setenv(name, value)
            monkeypatch.delenv(name + "_NEXT")
        assert "_NEXT" not in env.read_text(encoding="utf-8")
    finally:
        status, told = run("stop-messages", "--start")
    assert status == 0, told
    _send(api)
    assert "X-CSX-Signature-Next" not in receiver.seen[0][2]
    found = signed(new)
    assert len(found) == waiting.count("waiting") and all(found), (found, waiting)
    assert {d["status"] for d in _deliveries(api, owner, pid, hook["id"])} == {"sent"}


def test_B_09_the_webhook_of_the_server_is_held_too(api, capsys):
    pid, owner = _project(api)
    api.sql("UPDATE outbox_events SET status = 'sent' WHERE status = 'waiting'")
    api.sql(
        "INSERT INTO outbox_events (project_id, kind, payload) VALUES (%s, 'fix.waiting', '{}')",
        (pid,),
    )
    sent = []

    def post(_url, _body, headers):
        sent.append(headers)
        return 200

    settings = SenderSettings(
        database_url=api.role_url("csx_sender"),
        url="https://hooks.example.test/x",
        secret=b"o" * 32,
        next_secret=b"n" * 32,
    )
    assert admin(["stop-messages", "--database-url", api.owner_url]) == 0
    try:
        assert send_next(settings, post=post) is None and sent == []
    finally:
        assert admin(["stop-messages", "--start", "--database-url", api.owner_url]) == 0
    assert "1 messages wait" in capsys.readouterr().out
    assert send_next(settings, post=post) == "sent"
    assert {"X-CSX-Signature", "X-CSX-Signature-Next"} <= set(sent[0])
    status, answer = api(owner, "GET", f"/v1/projects/{pid}")
    assert status == 200 and answer["id"] == pid


def test_B_10_every_command_of_the_runbook_runs_in_trial_mode(csx, monkeypatch, tmp_path):
    text = (ROOT / "docs" / "RUNBOOK.md").read_text(encoding="utf-8")
    sections = {heading for heading, _ in runbook.commands(text)}
    assert sections == {
        "First start",
        "Update",
        "Going back",
        "Lost database",
        "Full disk",
        "Leaked token",
        "Broken chain",
    }
    server = local_db.start("ops")
    names = [f"ops_{uuid.uuid4().hex[:12]}" for _ in range(2)]
    for name in names:
        _on(server, f"CREATE DATABASE {name}")
    url, empty = (server.rsplit("/", 1)[0] + "/" + name for name in names)
    env, connections = tmp_path / ".env", tmp_path / "connections.env"
    env.write_text("A=1\n", encoding="utf-8")
    connections.write_text("B=2\n", encoding="utf-8")
    passwords = {
        "CSX_DB_API_PASSWORD": uuid.uuid4().hex,
        "CSX_DB_WORKER_PASSWORD": uuid.uuid4().hex,
    }
    try:
        _settings(monkeypatch, {"CSX_MIGRATION_DATABASE_URL": url, **passwords})
        assert admin(["migrate"]) == 0
        user_id = admin_user(url, "Rita Runbook")[0]
        project = _on(url, "INSERT INTO projects (name) VALUES ('p') RETURNING id")[0]["id"]
        hook = _on(
            url,
            "INSERT INTO connections (project_id, kind, name) VALUES (%s, 'webhook', 'w') "
            "RETURNING id",
            (project,),
        )[0]["id"]
        backup = tmp_path / "before.dump"
        monkeypatch.setenv("CSX_PG_BIN", str(local_db._bin()))
        assert admin(["backup", str(backup), "--database-url", url]) == 0
        values = {
            **os.environ,
            "CSX_DATABASE_URL": url.replace("postgres@", "csx_api@"),
            "SECRETS": str(tmp_path),
            "ENV_FILE": str(env),
            "CONNECTIONS_FILE": str(connections),
            "BACKUP": str(backup),
            "NEW_DATABASE_URL": empty,
            "PERSON_ID": str(user_id),
            "CONNECTION_ID": str(hook),
        }

        def look():
            return (
                _on(url, "SELECT count(*) AS n FROM audit_events"),
                _on(url, "SELECT count(*) AS n FROM api_tokens WHERE revoked_at IS NULL"),
                _on(url, "SELECT count(*) AS n FROM users"),
                _on(empty, "SELECT count(*) AS n FROM pg_tables WHERE schemaname = 'public'"),
                env.read_bytes() + connections.read_bytes(),
                backup.read_bytes(),
            )

        before = look()
        # "backup" refuses a file that is there, so the trial of it needs a new name.
        assert (
            runbook.run(text.replace('backup "$BACKUP"', 'backup "$BACKUP.new"'), values, "ours")
            == []
        )
        assert look() == before, "a command of the runbook changed something"
        # The kind job sets only what its kubectl commands need. Ours are not run there.
        assert runbook.run(text, {}, "none") == []
        sample = (
            "## X\n```sh\nkubectl create secret generic s --from-env-file=$SECRETS\n"
            'python -m cloudspartanx_api.admin backup "$BACKUP"\n```\n'
        )
        only = runbook.run(sample, {}, "kubectl")
        assert len(only) == 1 and "SECRETS is not set" in only[0], only
        # A command nobody can try is a failure, never passed over.
        added = text + "\n## Broken chain\n```sh\nrm -rf /var/lib/postgresql\n```\n"
        assert runbook.run(added, values, "none") == [
            "Broken chain: rm -rf /var/lib/postgresql: no trial mode is known for this command"
        ]
        with pytest.raises(ValueError, match="BACKUP is not set"):
            runbook.trial('python -m cloudspartanx_api.admin backup "$BACKUP"', {})
    finally:
        for name in names:
            _on(server, f"DROP DATABASE IF EXISTS {name} WITH (FORCE)")
    # The kubectl commands name what the stage really holds. The kind job runs them.
    code, shown = csx("stages", "show", "production", "--root", ROOT / "deploy" / "kubernetes")
    held = {(o["kind"].lower(), o["metadata"]["name"]) for o in json.loads(shown)["items"]}
    named = re.findall(r"\b(deployment|job)/([\w-]+)", text)
    assert code == 0 and named and set(named) <= held, set(named) - held
    job = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "python tools/runbook.py --kubectl" in job


def test_B_09_odd_settings_files_and_addresses_do_no_harm(api, monkeypatch, tmp_path, capsys):
    pid, owner = _project(api)
    kinds = {}
    for kind, settings in (("slack", {}), ("webhook", {"url": "https://hooks.acme.io/x"})):
        made = _ok(
            api(
                owner,
                "POST",
                f"/v1/projects/{pid}/connections",
                {"kind": kind, "name": kind, "settings": settings},
            ),
            201,
        )
        kinds[kind] = made["id"]
    env = tmp_path / "connections.env"
    # A byte order mark, Windows line ends, and one name twice: the last line is the one used.
    env.write_bytes(b"\xef\xbb\xbfCSX_DB_API_PASSWORD=a\r\nCSX_DB_API_PASSWORD=b\r\n# x\r\n")

    def run(*args, url=None):
        capsys.readouterr()
        status = admin([*map(str, args), "--database-url", url or api.owner_url])
        out = capsys.readouterr()
        return status, out.out + out.err

    # A Slack address is given by Slack. A made-up one would break the connection.
    for cid, words in (
        (kinds["slack"], "given by the other service"),
        (str(uuid.uuid4()), "no connection"),
    ):
        for trial in ([], ["--trial"]):
            status, told = run("new-keys", "--connection", cid, "--env-file", env, *trial)
            assert status == 1 and words in told and "Next:" in told, told
    assert run("new-keys", "--connection", kinds["webhook"], "--env-file", env)[0] == 0
    assert run("new-keys", "--connection", kinds["webhook"], "--env-file", env, "--finish")[0] == 0
    api.sql("SELECT 1")
    settings = env.read_bytes().decode("utf-8")
    assert "\ufeff" not in settings and settings.count("_NEXT") == 0, settings
    assert settings.count("=") == 3, settings
    ops_write(env, {"CSX_DB_API_PASSWORD": "c"})
    assert env.read_text(encoding="utf-8").count("CSX_DB_API_PASSWORD") == 1
    assert "CSX_DB_API_PASSWORD=c\n" in env.read_text(encoding="utf-8")
    # The password never stands on the command line of pg_dump, in whichever way it was written.
    monkeypatch.setenv("CSX_PG_BIN", str(local_db._bin()))
    place = api.owner_url.split("@", 1)[1]
    for url in (
        f"host=127.0.0.1 dbname=x user=postgres password={PASSWORD}",
        f"postgresql://postgres@{place}?password={PASSWORD}",
    ):
        status, told = run("backup", tmp_path / "x.dump", url=url)
        assert status == 1 and "postgresql://user:password@host" in told and PASSWORD not in told
        assert not list(tmp_path.glob("x.dump*"))
    # Half a backup of another run is not written over.
    (tmp_path / "y.dump.part").write_bytes(b"running")
    status, told = run("backup", tmp_path / "y.dump")
    assert status == 1 and "Next:" in told, told
    assert (tmp_path / "y.dump.part").read_bytes() == b"running"
