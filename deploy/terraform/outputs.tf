output "cluster_name" {
  value = aws_eks_cluster.this.name
}

output "image_repository" {
  value = aws_ecr_repository.this.repository_url
}

output "database_address" {
  value = aws_db_instance.this.address
}

output "database_password_secret" {
  value = aws_db_instance.this.master_user_secret[0].secret_arn
}
