# Og-Auth itself, from the Helm chart in this repository.

resource "random_bytes" "master_key" {
  length = 32
}

resource "kubernetes_namespace_v1" "og_auth" {
  metadata {
    name = "og-auth"
  }
}

resource "kubernetes_secret_v1" "og_auth" {
  metadata {
    name      = "og-auth"
    namespace = kubernetes_namespace_v1.og_auth.metadata[0].name
  }
  data = {
    OGAUTH_MASTER_KEY = random_bytes.master_key.base64
    # Encrypted (rds.force_ssl). For certificate verification too, mount the
    # RDS CA bundle into the pods and use sslmode=verify-full&sslrootcert=…
    OGAUTH_DATABASE_URL        = "postgres://ogauth:${random_password.db.result}@${aws_db_instance.postgres.address}:5432/ogauth?sslmode=require"
    OGAUTH_REDIS_URL           = "rediss://:${random_password.redis.result}@${aws_elasticache_replication_group.redis.primary_endpoint_address}:6379/0"
    OGAUTH_EMAIL_SMTP_PASSWORD = var.smtp.password
  }
}

resource "helm_release" "og_auth" {
  name      = "og-auth"
  namespace = kubernetes_namespace_v1.og_auth.metadata[0].name
  chart     = "${path.module}/../../helm/og-auth"

  values = [yamlencode({
    image = { repository = var.image_repository, tag = var.image_tag }
    config = {
      publicUrl = var.public_url
      env       = "production"
      email = {
        from         = var.smtp.from
        smtpHost     = var.smtp.host
        smtpPort     = var.smtp.port
        smtpUsername = var.smtp.username
        smtpTls      = "starttls"
      }
    }
    existingSecret = kubernetes_secret_v1.og_auth.metadata[0].name
    worker         = { enabled = true }
    autoscaling    = { enabled = true }
    networkPolicy  = { enabled = true }
  })]
}
