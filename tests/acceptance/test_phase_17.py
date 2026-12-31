"""Phase 17: more automatic fixes. Every expected answer is written by hand."""

from __future__ import annotations

from pathlib import Path


def _folder(tmp_path: Path, name: str, text: str) -> Path:
    folder = tmp_path / name
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "main.tf").write_text(text, encoding="utf-8", newline="\n")
    return folder


def _db(line: str) -> str:
    return (
        'resource "aws_db_instance" "db" {\n'
        '  engine            = "postgres"\n'
        "  storage_encrypted = true\n"
        f"  {line}\n"
        "}\n"
    )


def _key(line: str) -> str:
    return f'resource "aws_kms_key" "k" {{\n  description = "d"\n  {line}\n}}\n'


def _trail(line: str) -> str:
    return (
        'resource "aws_cloudtrail" "t" {\n'
        '  name           = "t"\n'
        '  s3_bucket_name = "logs"\n'
        f"  {line}\n"
        "}\n"
    )


def _port(source: str) -> str:
    return (
        'resource "aws_security_group" "web" {\n'
        '  name = "web"\n'
        "  ingress {\n"
        "    from_port   = 8080\n"
        "    to_port     = 8080\n"
        '    protocol    = "tcp"\n'
        f'    cidr_blocks = ["{source}"]\n'
        "  }\n"
        "}\n"
    )


BUCKET = 'resource "aws_s3_bucket" "b" {\n  bucket = "reports"\n}\n'
ENCRYPTION = (
    'resource "aws_s3_bucket_server_side_encryption_configuration" "b" {\n'
    "  bucket = aws_s3_bucket.b.id\n"
    "  rule {\n"
    "    apply_server_side_encryption_by_default {\n"
    '      sse_algorithm = "AES256"\n'
    "    }\n"
    "  }\n"
    "}\n"
)

# (name, unsafe code, safe code)
DIRECTIONS = [
    ("public", _db("publicly_accessible = true"), _db("publicly_accessible = false")),
    ("backups", _db("backup_retention_period = 0"), _db("backup_retention_period = 7")),
    ("protection", _db("deletion_protection = false"), _db("deletion_protection = true")),
    ("rotation", _key("enable_key_rotation = false"), _key("enable_key_rotation = true")),
    ("bucket", BUCKET, BUCKET + ENCRYPTION),
    ("trail", _trail("enable_logging = false"), _trail("enable_logging = true")),
    ("port", _port("0.0.0.0/0"), _port("10.1.0.0/16")),
]


def test_17_03_safe_is_pass_and_the_opposite_is_block(csx, tmp_path: Path) -> None:
    safe, opposite = {}, {}
    for name, unsafe_code, safe_code in DIRECTIONS:
        unsafe = _folder(tmp_path, f"{name}-unsafe", unsafe_code)
        good = _folder(tmp_path, f"{name}-safe", safe_code)
        code, out = csx("check", "--old", unsafe, "--new", good)
        safe[name] = (code, out.splitlines()[0])
        code, out = csx("check", "--old", good, "--new", unsafe)
        opposite[name] = (code, out.splitlines()[0])
    names = ["public", "backups", "protection", "rotation", "bucket", "trail", "port"]
    assert safe == {n: (0, "Result: PASS") for n in names}
    assert opposite == {n: (1, "Result: BLOCK") for n in names}


def test_17_04_safe_beside_dangerous_or_unclear(csx, tmp_path: Path) -> None:
    before = _key("enable_key_rotation = false")
    after = _key("enable_key_rotation = true")
    old = _folder(tmp_path, "old", before + _port("10.1.0.0/16"))
    new = _folder(tmp_path, "new", after + _port("0.0.0.0/0"))
    code, out = csx("check", "--old", old, "--new", new)
    assert (code, out.splitlines()[0]) == (1, "Result: BLOCK")
    assert "port 8080-8080 was closed to the internet" in out

    old = _folder(tmp_path, "old2", before)
    new = _folder(tmp_path, "new2", _key("enable_key_rotation = true\n  multi_region = true"))
    code, out = csx("check", "--old", old, "--new", new)
    assert (code, out.splitlines()[0]) == (2, "Result: NOT_CHECKED")
    assert "aws_kms_key.k" in out


def test_17_05_a_missing_value_is_the_provider_default(csx, tmp_path: Path) -> None:
    bare_db, bare_key, bare_trail = _db(""), _key(""), _trail("")
    cases = {
        # missing is false: writing true is safe, writing public true is not
        "protection_on": (bare_db, _db("deletion_protection = true")),
        "made_public": (bare_db, _db("publicly_accessible = true")),
        # missing is 0 days
        "backups_on": (bare_db, _db("backup_retention_period = 7")),
        "rotation_on": (bare_key, _key("enable_key_rotation = true")),
        # a trail logs by default
        "trail_off": (bare_trail, _trail("enable_logging = false")),
        # no certain default for an existing disk: never a Pass
        "disk": (
            'resource "aws_ebs_volume" "v" {\n  availability_zone = "us-east-1a"\n  size = 8\n}\n',
            'resource "aws_ebs_volume" "v" {\n  availability_zone = "us-east-1a"\n  size = 8\n'
            "  encrypted = true\n}\n",
        ),
    }
    said = {}
    for name, (old_code, new_code) in cases.items():
        old = _folder(tmp_path, f"{name}-old", old_code)
        new = _folder(tmp_path, f"{name}-new", new_code)
        said[name] = csx("check", "--old", old, "--new", new)
    results = {name: out.splitlines()[0] for name, (_, out) in said.items()}
    assert results == {
        "protection_on": "Result: PASS",
        "made_public": "Result: BLOCK",
        "backups_on": "Result: PASS",
        "rotation_on": "Result: PASS",
        "trail_off": "Result: BLOCK",
        "disk": "Result: NOT_CHECKED",
    }
    assert "true to false" not in said["protection_on"][1]
    assert "true (provider default) to false" in said["trail_off"][1]

    from cloudspartanx.safe_directions import SAFE_DIRECTIONS

    known = [d for d in SAFE_DIRECTIONS.values() if d.default is not None]
    assert len(known) == 6 and all(d.doc_url.startswith("https://") for d in known)
