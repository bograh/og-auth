# Og-Auth on AWS (Terraform example)

A production-shaped starting point:

- **VPC:** three availability zones, with private subnets for the cluster
  and a separate set for the database.
- **EKS:** a managed Graviton node group.
- **RDS PostgreSQL 17:** Multi-AZ, encrypted at rest, TLS required,
  private, with 14 days of backups and deletion protection.
- **ElastiCache Redis 7:** Multi-AZ with failover, encrypted at rest and in
  transit, and an auth token.
- **Og-Auth:** installed with the Helm chart in `deploy/helm/og-auth`,
  with a separate worker, autoscaling and network policies on.

Only the cluster's nodes can reach the database and Redis.

```sh
cd deploy/terraform/aws
terraform init
terraform apply \
  -var public_url=https://auth.example.com \
  -var image_tag=1.0.0 \
  -var 'smtp={host="smtp.example.com",port=587,username="og-auth",password="…",from="Og-Auth <no-reply@example.com>"}'
```

Pass the SMTP password through `TF_VAR_smtp` or a `.tfvars` file that
stays out of version control.

## Things to know

- **State holds secrets:** the database password, the Redis token and the
  master key. Use the encrypted S3 backend sketched in `versions.tf`, and
  restrict who can read it.
- **The master key encrypts every secret Og-Auth stores.** If it is lost,
  those secrets can't be recovered. Back it up outside Terraform
  (`kubectl get secret og-auth -n og-auth -o jsonpath='{.data.OGAUTH_MASTER_KEY}'`),
  and never let Terraform replace `random_bytes.master_key`.
- **Ingress isn't included,** because DNS, certificates and the load
  balancer controller differ between setups. Install the AWS Load Balancer
  Controller, or your ingress of choice, and set `ingress.*` in the
  release values. Set `config.trustedProxies` to the load balancer's
  subnets so client IPs are right.
- **The database connection is encrypted but doesn't verify the
  certificate,** because RDS uses its own CA. For `verify-full`, mount the
  [RDS CA bundle](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/UsingWithRDS.SSL.html)
  into the pods.
- **Tearing down a test deployment:** set `-var deletion_protection=false`
  and apply, then destroy.
- **Validated, not applied:** `terraform validate` runs against this
  example, but it has not been applied to a real AWS account by the
  Og-Auth project yet.
