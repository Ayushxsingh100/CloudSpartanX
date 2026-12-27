# CloudSpartanX modular demo module: security groups and rules.

variable "vpc_id" {
  type = string
}

resource "aws_security_group" "app" {
  name        = "app"
  description = "Application security group"
  vpc_id      = var.vpc_id
}

resource "aws_security_group" "db" {
  name        = "db"
  description = "Database security group"
  vpc_id      = var.vpc_id
  egress      = []
}

resource "aws_security_group_rule" "app_ssh_public" {
  type              = "ingress"
  protocol          = "tcp"
  from_port         = 22
  to_port           = 22
  cidr_blocks       = ["0.0.0.0/0"]
  security_group_id = aws_security_group.app.id
}

resource "aws_security_group_rule" "app_egress_all" {
  type              = "egress"
  protocol          = "-1"
  from_port         = 0
  to_port           = 0
  cidr_blocks       = ["0.0.0.0/0"]
  security_group_id = aws_security_group.app.id
}

resource "aws_security_group_rule" "app_to_db_5432" {
  type                     = "ingress"
  protocol                 = "tcp"
  from_port                = 5432
  to_port                  = 5432
  source_security_group_id = aws_security_group.app.id
  security_group_id        = aws_security_group.db.id
}

output "app_sg_id" {
  value = aws_security_group.app.id
}

output "db_sg_id" {
  value = aws_security_group.db.id
}
