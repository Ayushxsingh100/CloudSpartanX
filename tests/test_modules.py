"""Step 6a tests: local module expansion (5 cases)."""

from __future__ import annotations

import shutil
from pathlib import Path

from cloudspartanx.checker import BLOCK, NOT_CHECKED, PASS, check_folders

REPO_ROOT = Path(__file__).resolve().parents[1]
CANONICAL = REPO_ROOT / "engine" / "fixtures" / "canonical_regression"


def _build_modular_topology(
    root: Path,
    *,
    ssh_cidr: str | None = "0.0.0.0/0",
    include_egress: bool = True,
    include_db_rule: bool = True,
    module_meta: str = "",
    ssh_via_var: bool = False,
    ssh_var_value: str = "10.0.0.0/8",
    use_for_each: bool = False,
    extra_root_tf: str = "",
) -> Path:
    mod_dir = root / "modules" / "sec"
    mod_dir.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(CANONICAL / "baseline" / "versions.tf", root / "versions.tf")

    ssh_block = ""
    if ssh_cidr is not None or ssh_via_var:
        cidr_expr = "var.ssh_cidr" if ssh_via_var else f'"{ssh_cidr}"'
        ssh_block = f"""
resource "aws_security_group_rule" "app_ssh_public" {{
  type              = "ingress"
  protocol          = "tcp"
  from_port         = 22
  to_port           = 22
  cidr_blocks       = [{cidr_expr}]
  security_group_id = aws_security_group.app.id
}}
"""
    egress_block = ""
    if include_egress:
        egress_block = """
resource "aws_security_group_rule" "app_egress_all" {
  type              = "egress"
  protocol          = "-1"
  from_port         = 0
  to_port           = 0
  cidr_blocks       = ["0.0.0.0/0"]
  security_group_id = aws_security_group.app.id
}
"""
    db_rule_block = ""
    if include_db_rule:
        db_rule_block = """
resource "aws_security_group_rule" "app_to_db_5432" {
  type                     = "ingress"
  protocol                 = "tcp"
  from_port                = 5432
  to_port                  = 5432
  source_security_group_id = aws_security_group.app.id
  security_group_id        = aws_security_group.db.id
}
"""
    app_ingress_empty = "  ingress     = []\n" if (ssh_cidr is None and not ssh_via_var) else ""
    app_egress_empty = "  egress      = []\n" if not include_egress else ""
    db_ingress_empty = "  ingress     = []\n" if not include_db_rule else ""
    var_decl = '\nvariable "ssh_cidr" {\n  type = string\n}\n' if ssh_via_var else ""

    (mod_dir / "main.tf").write_text(
        f"""
variable "vpc_id" {{
  type = string
}}
{var_decl}
resource "aws_security_group" "app" {{
  name        = "app"
  description = "Application security group"
  vpc_id      = var.vpc_id
{app_ingress_empty}{app_egress_empty}}}

resource "aws_security_group" "db" {{
  name        = "db"
  description = "Database security group"
  vpc_id      = var.vpc_id
{db_ingress_empty}  egress      = []
}}
{ssh_block}{egress_block}{db_rule_block}
output "app_sg_id" {{
  value = aws_security_group.app.id
}}

output "db_sg_id" {{
  value = aws_security_group.db.id
}}
""",
        encoding="utf-8",
    )

    var_arg = f'  ssh_cidr = "{ssh_var_value}"\n' if ssh_via_var else ""
    if use_for_each:
        mod_ref_app = 'module.sec["main"].app_sg_id'
        mod_ref_db = 'module.sec["main"].db_sg_id'
        meta = '  for_each = toset(["main"])\n' + module_meta
    else:
        mod_ref_app = "module.sec.app_sg_id"
        mod_ref_db = "module.sec.db_sg_id"
        meta = module_meta

    (root / "main.tf").write_text(
        f"""
resource "aws_vpc" "main" {{
  cidr_block           = "10.0.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = true
}}

resource "aws_subnet" "app" {{
  vpc_id                  = aws_vpc.main.id
  cidr_block              = "10.0.1.0/24"
  availability_zone       = "us-east-1a"
  map_public_ip_on_launch = false
}}

resource "aws_subnet" "db_a" {{
  vpc_id            = aws_vpc.main.id
  cidr_block        = "10.0.2.0/24"
  availability_zone = "us-east-1a"
}}

resource "aws_subnet" "db_b" {{
  vpc_id            = aws_vpc.main.id
  cidr_block        = "10.0.3.0/24"
  availability_zone = "us-east-1b"
}}

resource "aws_internet_gateway" "igw" {{
  vpc_id = aws_vpc.main.id
}}

resource "aws_route_table" "public" {{
  vpc_id = aws_vpc.main.id

  route {{
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.igw.id
  }}
}}

resource "aws_route_table_association" "app" {{
  subnet_id      = aws_subnet.app.id
  route_table_id = aws_route_table.public.id
}}

module "sec" {{
  source = "./modules/sec"
{meta}  vpc_id = aws_vpc.main.id
{var_arg}}}

resource "aws_instance" "app" {{
  ami                         = "ami-0123456789abcdef0"
  instance_type               = "t3.micro"
  subnet_id                   = aws_subnet.app.id
  vpc_security_group_ids      = [{mod_ref_app}]
  associate_public_ip_address = true
}}

resource "aws_db_subnet_group" "db" {{
  name       = "db"
  subnet_ids = [aws_subnet.db_a.id, aws_subnet.db_b.id]
}}

resource "aws_db_instance" "database" {{
  identifier                  = "dail-canonical-db"
  engine                      = "postgres"
  instance_class              = "db.t3.micro"
  allocated_storage           = 20
  username                    = "dbadmin"
  manage_master_user_password = true
  db_subnet_group_name        = aws_db_subnet_group.db.name
  vpc_security_group_ids      = [{mod_ref_db}]
  publicly_accessible         = false
  skip_final_snapshot         = true
}}
{extra_root_tf}
""",
        encoding="utf-8",
    )
    return root


def test_local_module_good_fix_passes_and_bad_fix_blocks(tmp_path: Path) -> None:
    old = _build_modular_topology(tmp_path / "old", ssh_cidr="0.0.0.0/0")
    good = _build_modular_topology(tmp_path / "good", ssh_cidr=None)
    bad = _build_modular_topology(tmp_path / "bad", ssh_cidr=None, include_db_rule=False)

    r_good = check_folders(old, good)
    assert r_good.outcome == PASS, r_good.format_plain()

    r_bad = check_folders(old, bad)
    assert r_bad.outcome == BLOCK, r_bad.format_plain()
    plain = r_bad.format_plain()
    assert "INV-FUNC-001" in plain
    assert "sec__" not in plain


def test_ssh_range_from_module_input_private_to_public_blocks(tmp_path: Path) -> None:
    old = _build_modular_topology(tmp_path / "old", ssh_via_var=True, ssh_var_value="10.0.0.0/8")
    new = _build_modular_topology(tmp_path / "new", ssh_via_var=True, ssh_var_value="0.0.0.0/0")
    report = check_folders(old, new)
    assert report.outcome == BLOCK, report.format_plain()
    assert "sec__" not in report.format_plain()


def test_for_each_module_bad_change_blocks(tmp_path: Path) -> None:
    old = _build_modular_topology(tmp_path / "old", ssh_cidr="0.0.0.0/0", use_for_each=True)
    bad = _build_modular_topology(
        tmp_path / "bad", ssh_cidr=None, include_db_rule=False, use_for_each=True
    )
    report = check_folders(old, bad)
    assert report.outcome == BLOCK, report.format_plain()
    assert "sec__" not in report.format_plain()


def test_unknown_count_module_is_not_checked_and_still_blocks_root_ssh(tmp_path: Path) -> None:
    extra_var = 'variable "n" {\n  type = number\n}\n'
    unknown_mod = (
        '\nmodule "extra" {\n'
        '  source = "./modules/sec"\n'
        "  count  = var.n\n"
        "  vpc_id = aws_vpc.main.id\n"
        "}\n"
    )
    old = _build_modular_topology(
        tmp_path / "old", ssh_cidr=None, extra_root_tf=extra_var + unknown_mod
    )
    same = _build_modular_topology(
        tmp_path / "same", ssh_cidr=None, extra_root_tf=extra_var + unknown_mod
    )
    r_nc = check_folders(old, same)
    assert r_nc.outcome == NOT_CHECKED, r_nc.format_plain()
    assert "module.extra" in r_nc.format_plain()

    root_ssh = (
        extra_var + unknown_mod + '\nresource "aws_security_group" "root_ssh_sg" {\n'
        '  name   = "root_ssh_sg"\n'
        "  vpc_id = aws_vpc.main.id\n"
        "  ingress {\n"
        '    protocol    = "tcp"\n'
        "    from_port   = 22\n"
        "    to_port     = 22\n"
        '    cidr_blocks = ["0.0.0.0/0"]\n'
        "  }\n"
        "  egress = []\n"
        "}\n"
    )
    with_ssh = _build_modular_topology(tmp_path / "with_ssh", ssh_cidr=None, extra_root_tf=root_ssh)
    r_blk = check_folders(old, with_ssh)
    assert r_blk.outcome == BLOCK, r_blk.format_plain()


def test_changed_providers_argument_in_module_call_is_not_checked(tmp_path: Path) -> None:
    old = _build_modular_topology(
        tmp_path / "old", ssh_cidr=None, module_meta="  providers = { aws = aws }\n"
    )
    new = _build_modular_topology(
        tmp_path / "new", ssh_cidr=None, module_meta="  providers = { aws = aws.west }\n"
    )
    report = check_folders(old, new)
    assert report.outcome == NOT_CHECKED, report.format_plain()
    assert "providers" in report.format_plain()


def test_downloaded_module_with_and_without_modules_json(tmp_path: Path) -> None:
    import json

    def _make_downloaded(root: Path, *, with_json: bool, ssh_cidr: str | None) -> Path:
        mod_src = _build_modular_topology(tmp_path / f"src_{root.name}", ssh_cidr=ssh_cidr)
        dl_dir = root / ".terraform" / "modules" / "sec"
        dl_dir.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(mod_src / "modules" / "sec" / "main.tf", dl_dir / "main.tf")
        root_text = (mod_src / "main.tf").read_text(encoding="utf-8")
        root_text = root_text.replace(
            'source = "./modules/sec"',
            'source  = "registry.terraform.io/example/sec/aws"\n  version = "1.0.0"',
        )
        (root / "main.tf").write_text(root_text, encoding="utf-8")
        shutil.copyfile(mod_src / "versions.tf", root / "versions.tf")
        if with_json:
            (root / ".terraform" / "modules" / "modules.json").write_text(
                json.dumps(
                    {
                        "Modules": [
                            {
                                "Key": "",
                                "Source": "",
                                "Dir": ".",
                            },
                            {
                                "Key": "sec",
                                "Source": "registry.terraform.io/example/sec/aws",
                                "Version": "1.0.0",
                                "Dir": ".terraform/modules/sec",
                            },
                        ]
                    }
                ),
                encoding="utf-8",
            )
        return root

    old_dl = _make_downloaded(tmp_path / "dl_old", with_json=True, ssh_cidr="0.0.0.0/0")
    new_dl = _make_downloaded(tmp_path / "dl_new", with_json=True, ssh_cidr=None)
    r_ok = check_folders(old_dl, new_dl)
    assert r_ok.outcome == PASS, r_ok.format_plain()

    missing = _make_downloaded(tmp_path / "dl_missing", with_json=False, ssh_cidr=None)
    r_missing = check_folders(missing, missing)
    assert r_missing.outcome == NOT_CHECKED, r_missing.format_plain()
    assert "terraform get" in r_missing.format_plain()


def test_module_demo_ends_trusted_and_changes_only_module_file(tmp_path: Path) -> None:
    from llm.validation.patch import TerraformCheck

    from cloudspartanx.demo import run_demo

    def stub_tf(_dir: Path) -> TerraformCheck:
        return TerraformCheck(ok=True, versions={"terraform": "stub"}, error="")

    result = run_demo(
        modules=True,
        terraform_validate=stub_tf,
        history_path=tmp_path / "history.jsonl",
    )
    assert result.fix_result.outcome == PASS
    assert result.verify_result.trusted is True
    assert result.changed_files == ("modules/sec/main.tf",), result.changed_files


def test_shared_module_edit_checked_in_both_instances(tmp_path: Path) -> None:
    from cloudspartanx.expand import expand_folder
    from cloudspartanx.writeback import apply_patch_to_source

    def make_shared(root: Path, *, second_has_db: bool) -> Path:
        mod = root / "modules" / "sec"
        mod.mkdir(parents=True, exist_ok=True)
        (mod / "main.tf").write_text(
            'variable "vpc_id" {\n  type = string\n}\n'
            'variable "open_ssh" {\n  type    = bool\n  default = true\n}\n'
            'resource "aws_security_group" "sg" {\n'
            '  name   = "shared"\n'
            "  vpc_id = var.vpc_id\n"
            "}\n"
            'resource "aws_security_group_rule" "ssh" {\n'
            '  type              = "ingress"\n'
            '  protocol          = "tcp"\n'
            "  from_port         = 22\n"
            "  to_port           = 22\n"
            '  cidr_blocks       = ["0.0.0.0/0"]\n'
            "  security_group_id = aws_security_group.sg.id\n"
            "}\n"
            'resource "aws_security_group_rule" "egress" {\n'
            '  type              = "egress"\n'
            '  protocol          = "-1"\n'
            "  from_port         = 0\n"
            "  to_port           = 0\n"
            '  cidr_blocks       = ["0.0.0.0/0"]\n'
            "  security_group_id = aws_security_group.sg.id\n"
            "}\n"
            'output "sg_id" {\n  value = aws_security_group.sg.id\n}\n',
            encoding="utf-8",
        )
        db_section = ""
        if second_has_db:
            db_section = (
                'resource "aws_subnet" "db_a" {\n'
                "  vpc_id = aws_vpc.main.id\n"
                '  cidr_block = "10.0.2.0/24"\n'
                '  availability_zone = "us-east-1a"\n'
                "}\n"
                'resource "aws_subnet" "db_b" {\n'
                "  vpc_id = aws_vpc.main.id\n"
                '  cidr_block = "10.0.3.0/24"\n'
                '  availability_zone = "us-east-1b"\n'
                "}\n"
                'resource "aws_db_subnet_group" "db" {\n'
                '  name = "db"\n'
                "  subnet_ids = [aws_subnet.db_a.id, aws_subnet.db_b.id]\n"
                "}\n"
                'resource "aws_security_group" "db" {\n'
                '  name = "db"\n'
                "  vpc_id = aws_vpc.main.id\n"
                "  egress = []\n"
                "}\n"
                'resource "aws_security_group_rule" "db_in" {\n'
                '  type = "ingress"\n'
                '  protocol = "tcp"\n'
                "  from_port = 5432\n"
                "  to_port = 5432\n"
                "  source_security_group_id = module.second.sg_id\n"
                "  security_group_id = aws_security_group.db.id\n"
                "}\n"
                'resource "aws_instance" "second_app" {\n'
                '  ami = "ami-0123456789abcdef0"\n'
                '  instance_type = "t3.micro"\n'
                "  subnet_id = aws_subnet.app.id\n"
                "  vpc_security_group_ids = [module.second.sg_id]\n"
                "}\n"
                'resource "aws_db_instance" "db" {\n'
                '  identifier = "shared-db"\n'
                '  engine = "postgres"\n'
                '  instance_class = "db.t3.micro"\n'
                "  allocated_storage = 20\n"
                '  username = "dbadmin"\n'
                "  manage_master_user_password = true\n"
                "  db_subnet_group_name = aws_db_subnet_group.db.name\n"
                "  vpc_security_group_ids = [aws_security_group.db.id]\n"
                "  publicly_accessible = false\n"
                "  skip_final_snapshot = true\n"
                "}\n"
            )
        (root / "main.tf").write_text(
            'resource "aws_vpc" "main" {\n  cidr_block = "10.0.0.0/16"\n}\n'
            'resource "aws_subnet" "app" {\n'
            "  vpc_id = aws_vpc.main.id\n"
            '  cidr_block = "10.0.1.0/24"\n'
            '  availability_zone = "us-east-1a"\n'
            "}\n"
            'module "first" {\n  source = "./modules/sec"\n  vpc_id = aws_vpc.main.id\n}\n'
            'module "second" {\n  source = "./modules/sec"\n  vpc_id = aws_vpc.main.id\n}\n'
            + db_section,
            encoding="utf-8",
        )
        return root

    src = make_shared(tmp_path / "src", second_has_db=True)
    exp = expand_folder(src, out_dir=tmp_path / "exp")
    bad_patch = (
        'resource "aws_security_group" "first__sg" {\n'
        '  name    = "shared"\n'
        "  vpc_id  = local.first__var_vpc_id\n"
        "  ingress = []\n"
        "  egress  = []\n"
        "}\n"
    )
    wb = apply_patch_to_source(
        src,
        tmp_path / "patched",
        exp,
        bad_patch,
        [
            "aws_security_group.first__sg",
            "aws_security_group_rule.first__ssh",
            "aws_security_group_rule.first__egress",
        ],
    )
    assert wb.affected_instances == 2
    report = check_folders(src, wb.dst_dir)
    assert report.outcome == BLOCK, report.format_plain()
    assert "INV-FUNC-001" in report.format_plain()


def test_downloaded_module_finding_goes_to_person_with_zero_model_calls(tmp_path: Path) -> None:
    import json

    from llm.adapter.fake import FakeProvider

    from cloudspartanx.fixer import run_fix_loop

    mod_src = _build_modular_topology(tmp_path / "mod_src", ssh_cidr="0.0.0.0/0")
    root = tmp_path / "proj"
    dl_dir = root / ".terraform" / "modules" / "sec"
    dl_dir.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(mod_src / "modules" / "sec" / "main.tf", dl_dir / "main.tf")
    root_text = (
        (mod_src / "main.tf")
        .read_text(encoding="utf-8")
        .replace(
            'source = "./modules/sec"',
            'source  = "registry.terraform.io/example/sec/aws"\n  version = "1.0.0"',
        )
    )
    (root / "main.tf").write_text(root_text, encoding="utf-8")
    shutil.copyfile(mod_src / "versions.tf", root / "versions.tf")
    (root / ".terraform" / "modules" / "modules.json").write_text(
        json.dumps(
            {
                "Modules": [
                    {"Key": "", "Source": "", "Dir": "."},
                    {
                        "Key": "sec",
                        "Source": "registry.terraform.io/example/sec/aws",
                        "Version": "1.0.0",
                        "Dir": ".terraform/modules/sec",
                    },
                ]
            }
        ),
        encoding="utf-8",
    )

    provider = FakeProvider([])
    result = run_fix_loop(
        root,
        "module.sec.aws_security_group_rule.app_ssh_public",
        model_spec="scripted",
        provider=provider,
        terraform_validate=lambda _d: None,  # type: ignore[arg-type,return-value]
    )
    assert result.outcome == NOT_CHECKED
    assert len(provider.calls) == 0
    assert "module call" in result.reasons[0]


def test_run_fix_loop_on_module_demo_uses_real_address_and_hides_plain_names(
    tmp_path: Path,
) -> None:
    """Part B1/B2: run_fix_loop directly on demo/terraform-modules with real address."""
    import json

    from llm.validation.patch import TerraformCheck

    from cloudspartanx.fixer import run_fix_loop, save_fix_artifact

    demo_mod = Path(__file__).resolve().parents[1] / "demo" / "terraform-modules"
    code = tmp_path / "code"
    shutil.copytree(demo_mod, code)

    def stub_tf(_dir: Path) -> TerraformCheck:
        return TerraformCheck(ok=True, versions={"terraform": "stub"}, error="")

    result = run_fix_loop(
        code,
        "module.sec.aws_security_group_rule.app_ssh_public",
        model_spec="scripted",
        terraform_validate=stub_tf,
        work_root=tmp_path / "work",
    )
    assert result.outcome == PASS, result.format_plain()
    assert len(result.tries) == 2
    assert result.tries[0].result == BLOCK
    assert result.tries[1].result == PASS
    assert result.changed_files == ("modules/sec/main.tf",), result.changed_files

    artifact_dir = save_fix_artifact(
        result,
        code,
        address="module.sec.aws_security_group_rule.app_ssh_public",
        base_dir=tmp_path / "fixes",
    )
    payload_text = (artifact_dir / "result.json").read_text(encoding="utf-8")
    assert "sec__" not in payload_text, payload_text
    assert "sec__" not in result.format_plain(), result.format_plain()
    payload = json.loads(payload_text)
    assert payload["changed_files"] == ["modules/sec/main.tf"]


def test_envs_prod_with_parent_module_and_downloaded_module_proposes_only_module_file(
    tmp_path: Path, monkeypatch
) -> None:
    """Part B3/B4: envs/prod -> ../../modules/sec + downloaded module through fix and propose."""
    import json
    import os
    import subprocess

    from llm.validation.patch import TerraformCheck

    from cloudspartanx.fixer import run_fix_loop
    from cloudspartanx.propose import propose_fix

    def _git(cwd: Path, *args: str) -> str:
        proc = subprocess.run(
            ["git", *args],
            cwd=cwd,
            check=True,
            capture_output=True,
            text=True,
        )
        return proc.stdout.strip()

    # Set up local bare repo and clone
    bare = tmp_path / "remote.git"
    repo = tmp_path / "repo"
    gh_bin = tmp_path / "gh_bin"
    gh_bin.mkdir()
    if os.name == "nt":
        gh_script = gh_bin / "gh.bat"
        gh_script.write_text("@echo off\necho https://example.test/pr/2\n", encoding="utf-8")
    else:
        gh_script = gh_bin / "gh"
        gh_script.write_text("#!/bin/sh\necho https://example.test/pr/2\n", encoding="utf-8")
        gh_script.chmod(0o755)
    monkeypatch.setenv("PATH", f"{gh_bin}{os.pathsep}{os.environ.get('PATH', '')}")

    _git(tmp_path, "init", "--bare", "-b", "main", str(bare))
    _git(tmp_path, "clone", str(bare), str(repo))
    _git(repo, "config", "user.email", "test@example.test")
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "checkout", "-b", "main")

    # Layout: envs/prod calls ../../modules/sec and a downloaded module
    demo_mod = Path(__file__).resolve().parents[1] / "demo" / "terraform-modules"
    env_dir = repo / "envs" / "prod"
    mod_dir = repo / "modules" / "sec"
    env_dir.mkdir(parents=True, exist_ok=True)
    shutil.copytree(demo_mod / "modules" / "sec", mod_dir)

    main_text = (
        (demo_mod / "main.tf")
        .read_text(encoding="utf-8")
        .replace('source = "./modules/sec"', 'source = "../../modules/sec"')
    )
    main_text += (
        '\nmodule "helper" {\n'
        '  source  = "registry.terraform.io/example/helper/aws"\n'
        '  version = "1.0.0"\n'
        "}\n"
    )
    (env_dir / "main.tf").write_text(main_text, encoding="utf-8")

    # Commit repo without .terraform/modules
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "Initial envs/prod layout")
    _git(repo, "push", "-u", "origin", "main")

    # Add downloaded module locally (not committed, ignored)
    dl_dir = env_dir / ".terraform" / "modules" / "helper"
    dl_dir.mkdir(parents=True, exist_ok=True)
    (dl_dir / "main.tf").write_text('output "ok" {\n  value = "ok"\n}\n', encoding="utf-8")
    (env_dir / ".terraform" / "modules" / "modules.json").write_text(
        json.dumps(
            {
                "Modules": [
                    {"Key": "", "Source": "", "Dir": "."},
                    {
                        "Key": "helper",
                        "Source": "registry.terraform.io/example/helper/aws",
                        "Version": "1.0.0",
                        "Dir": ".terraform/modules/helper",
                    },
                ]
            }
        ),
        encoding="utf-8",
    )

    def stub_tf(_dir: Path) -> TerraformCheck:
        return TerraformCheck(ok=True, versions={"terraform": "stub"}, error="")

    fix_res = run_fix_loop(
        env_dir,
        "module.sec.aws_security_group_rule.app_ssh_public",
        model_spec="scripted",
        terraform_validate=stub_tf,
        work_root=tmp_path / "work",
    )
    assert fix_res.outcome == PASS, fix_res.format_plain()
    assert fix_res.code_subdir == "envs/prod", fix_res.code_subdir
    assert fix_res.changed_files == ("modules/sec/main.tf",), fix_res.changed_files
    assert fix_res.winning_dir is not None

    proposal = propose_fix(
        repo,
        fix_res.winning_dir,
        fix_res,
        problem_summary="Open SSH inside shared module",
        github=True,
        repo_root=repo,
        target_subdir=".",
        base_branch="main",
        is_demo=False,
        dl_modules_dir=env_dir / ".terraform" / "modules",
        code_subdir=fix_res.code_subdir,
    )
    assert proposal.pr_url == "https://example.test/pr/2"
    changed = _git(repo, "diff", "--name-only", "origin/main", proposal.branch_name)
    assert changed.splitlines() == ["modules/sec/main.tf"], changed


def test_root_newer_rule_type_ssh_fix_deletes_and_passes(tmp_path: Path) -> None:
    """Part B1: newer rule type in a root folder without modules is deleted and passes."""
    from llm.validation.patch import TerraformCheck

    from cloudspartanx.fixer import run_fix_loop

    demo_tf = Path(__file__).resolve().parents[1] / "demo" / "terraform"
    code = tmp_path / "code"
    shutil.copytree(demo_tf, code)
    main_tf = code / "main.tf"
    text = main_tf.read_text(encoding="utf-8")
    old_block = (
        'resource "aws_security_group_rule" "app_ssh_public" {\n'
        '  type              = "ingress"\n'
        '  protocol          = "tcp"\n'
        "  from_port         = 22\n"
        "  to_port           = 22\n"
        '  cidr_blocks       = ["0.0.0.0/0"]\n'
        "  security_group_id = aws_security_group.app.id\n"
        "}"
    )
    new_block = (
        'resource "aws_vpc_security_group_ingress_rule" "app_ssh_public" {\n'
        '  ip_protocol       = "tcp"\n'
        "  from_port         = 22\n"
        "  to_port           = 22\n"
        '  cidr_ipv4         = "0.0.0.0/0"\n'
        "  security_group_id = aws_security_group.app.id\n"
        "}"
    )
    assert old_block in text
    main_tf.write_text(text.replace(old_block, new_block), encoding="utf-8")

    def stub_tf(_dir: Path) -> TerraformCheck:
        return TerraformCheck(ok=True, versions={"terraform": "stub"}, error="")

    result = run_fix_loop(
        code,
        "aws_vpc_security_group_ingress_rule.app_ssh_public",
        model_spec="scripted",
        terraform_validate=stub_tf,
        work_root=tmp_path / "work",
    )
    assert result.outcome == PASS, result.format_plain()
    assert result.winning_dir is not None
    fixed_text = (result.winning_dir / "main.tf").read_text(encoding="utf-8")
    assert "aws_vpc_security_group_ingress_rule" not in fixed_text
    assert "app_ssh_public" not in fixed_text
