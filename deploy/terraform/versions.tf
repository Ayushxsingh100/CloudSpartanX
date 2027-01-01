terraform {
  required_version = "~> 1.15.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "6.53.0"
    }
  }
}

provider "aws" {
  region = var.region

  default_tags {
    tags = {
      app         = "cloudspartanx"
      Environment = var.stage
      Owner       = var.owner
    }
  }
}
