variable "region" {
  description = "AWS region."
  type        = string
  default     = "eu-west-1"
}

variable "environment" {
  description = "A name for this deployment, used in resource names (e.g. prod, staging)."
  type        = string
  default     = "prod"
}

variable "public_url" {
  description = "Og-Auth's public URL, e.g. https://auth.example.com. It is the token issuer."
  type        = string
}

variable "image_tag" {
  description = "Og-Auth image tag (a release version, e.g. 1.0.0)."
  type        = string
}

variable "image_repository" {
  description = "Og-Auth image repository."
  type        = string
  default     = "ghcr.io/og-auth/og-auth"
}

variable "kubernetes_version" {
  description = "EKS Kubernetes version."
  type        = string
  default     = "1.34"
}

variable "node_instance_types" {
  description = "Instance types for the EKS managed node group."
  type        = list(string)
  default     = ["m7g.large"]
}

variable "db_instance_class" {
  description = "RDS instance class."
  type        = string
  default     = "db.m7g.large"
}

variable "redis_node_type" {
  description = "ElastiCache node type."
  type        = string
  default     = "cache.m7g.large"
}

variable "deletion_protection" {
  description = "Protect the database from deletion. Turn off only to tear down a test deployment."
  type        = bool
  default     = true
}

variable "smtp" {
  description = "SMTP settings for email. The password is a secret: pass it with TF_VAR_smtp or a .tfvars file kept out of version control."
  type = object({
    host     = string
    port     = number
    username = string
    password = string
    from     = string
  })
  sensitive = true
}
