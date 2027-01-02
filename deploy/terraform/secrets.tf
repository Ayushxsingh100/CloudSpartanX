# The places for the secrets of deploy/kubernetes/README.md. Terraform writes no value into them,
# so no value is ever in the code or in the state.
resource "aws_secretsmanager_secret" "this" {
  for_each = toset(["db-migrate", "db-api", "db-worker", "db-sender", "db-ai", "connections"])

  name                    = "${local.name}/${each.key}"
  kms_key_id              = aws_kms_key.this.arn
  recovery_window_in_days = 30
}
