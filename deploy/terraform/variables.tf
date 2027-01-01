variable "region" {
  description = "The AWS region of the platform."
  type        = string
  default     = "ap-south-1"
}

variable "stage" {
  description = "test or production."
  type        = string
  default     = "test"

  validation {
    condition     = contains(["test", "production"], var.stage)
    error_message = "The stage is test or production."
  }
}

variable "owner" {
  description = "Who answers for the platform: a person or a team. It becomes the Owner tag."
  type        = string

  validation {
    condition     = length(trimspace(var.owner)) > 0
    error_message = "Name who answers for the platform."
  }
}

variable "admin_cidrs" {
  description = "Addresses that may reach the Kubernetes API from outside. Empty means none."
  type        = list(string)
  default     = []

  validation {
    condition     = !contains(var.admin_cidrs, "0.0.0.0/0")
    error_message = "Name your own addresses, not all of the internet."
  }
}

variable "node_type" {
  description = "Machine type of the Kubernetes nodes."
  type        = string
  default     = "t3.medium"
}

variable "node_count" {
  description = "Number of Kubernetes nodes."
  type        = number
  default     = 2
}

variable "database_class" {
  description = "Machine type of the database."
  type        = string
  default     = "db.t4g.small"
}

locals {
  name       = "cloudspartanx-${var.stage}"
  production = var.stage == "production"
}
