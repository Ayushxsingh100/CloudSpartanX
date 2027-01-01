"""Terraform text of the tested setups, for a person to copy. It is never run by the product.

The command ``architect`` writes no Terraform. The website shows these texts beside its answer.
Nothing here is open to the internet on port 22, and no database is public.
"""

from __future__ import annotations

from typing import Final

_HEAD: Final = """# Starting point for "%s". Read it, change the names, then check it.
# CloudSpartanX does not run it.
provider "aws" {
  region = "%s"
}
"""
_BUCKET: Final = """
resource "aws_s3_bucket" "%(name)s" {
  bucket = "change-me-%(name)s"
}

resource "aws_s3_bucket_public_access_block" "%(name)s" {
  bucket                  = aws_s3_bucket.%(name)s.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
"""
_NETWORK: Final = """
resource "aws_vpc" "main" {
  cidr_block = "10.20.0.0/16"
}

resource "aws_subnet" "a" {
  vpc_id            = aws_vpc.main.id
  cidr_block        = "10.20.1.0/24"
  availability_zone = "%(region)sa"
}

resource "aws_subnet" "b" {
  vpc_id            = aws_vpc.main.id
  cidr_block        = "10.20.2.0/24"
  availability_zone = "%(region)sb"
}

resource "aws_security_group" "app" {
  name   = "app"
  vpc_id = aws_vpc.main.id
}
"""
_SERVER: Final = """
resource "aws_instance" "app" {
  ami                         = "ami-change-me"
  instance_type               = "%(size)s"
  subnet_id                   = aws_subnet.a.id
  vpc_security_group_ids      = [aws_security_group.app.id]
  associate_public_ip_address = false
}
"""
_DATABASE: Final = """
resource "aws_db_subnet_group" "db" {
  name       = "db"
  subnet_ids = [aws_subnet.a.id, aws_subnet.b.id]
}

resource "aws_db_instance" "db" {
  identifier                  = "app-db"
  engine                      = "postgres"
  instance_class              = "db.t3.micro"
  allocated_storage           = 20
  username                    = "app"
  manage_master_user_password = true
  db_subnet_group_name        = aws_db_subnet_group.db.name
  publicly_accessible         = false
  storage_encrypted           = true
  multi_az                    = %(multi_az)s
}
"""
_QUEUE: Final = """
resource "aws_sqs_queue" "work" {
  name                    = "work"
  sqs_managed_sse_enabled = true
}
"""
_FUNCTION: Final = """
resource "aws_iam_role" "fn" {
  name = "fn"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action    = "sts:AssumeRole"
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
    }]
  })
}

resource "aws_lambda_function" "fn" {
  function_name = "fn"
  role          = aws_iam_role.fn.arn
  runtime       = "python3.12"
  handler       = "main.handler"
  filename      = "function.zip"
}
"""
_NOTE: Final = """
# Not written here, because their choices are yours: %s.
"""


def terraform_for(setup_id: str, parts: list[str], region: str | None) -> str:
    """Terraform of the parts that are safe to write. The other parts are named, not guessed."""
    place = region if region and region != "unknown" else "us-east-1"
    text = " ".join(parts).lower()
    out = _HEAD % (setup_id, place)
    written: set[str] = set()

    def covers(words: tuple[str, ...]) -> bool:
        hits = {p for p in parts if any(w in p.lower() for w in words)}
        written.update(hits)
        return bool(hits)

    if covers(("ec2", "rds")):
        out += _NETWORK % {"region": place}
    if "ec2" in text:
        out += _SERVER % {"size": "t3.micro"}
    if "rds" in text:
        out += _DATABASE % {"multi_az": "true" if "multi" in text else "false"}
    if covers(("s3",)):
        out += _BUCKET % {"name": "files"}
    if covers(("sqs",)):
        out += _QUEUE
    if covers(("lambda",)):
        out += _FUNCTION
    rest = [p for p in parts if p not in written]
    return out + (_NOTE % ", ".join(rest) if rest else "")
