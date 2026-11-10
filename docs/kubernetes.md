# Kubernetes (Helm)

```sh
kubectl create secret generic og-auth \
  --from-literal=OGAUTH_MASTER_KEY="$(openssl rand -base64 32)" \
  --from-literal=OGAUTH_DATABASE_URL="postgres://…" \
  --from-literal=OGAUTH_REDIS_URL="rediss://…"

helm install og-auth deploy/helm/og-auth \
  --set config.publicUrl=https://auth.example.com \
  --set config.trustedProxies=10.0.0.0/8 \
  --set ingress.enabled=true --set ingress.host=auth.example.com
```

PostgreSQL 15+ and Redis 7+ are prerequisites; managed services are
recommended.

## What the chart does

- **Migrations before rollout.** Each install or upgrade runs `og-auth
  migrate up` as a pre-install/pre-upgrade Job. New pods only start
  against a migrated schema, and old pods keep working during the rollout
  (migrations are expand/contract).
- **Zero-downtime rollouts.** `maxUnavailable: 0`, a PodDisruptionBudget,
  and readiness on `/readyz` (PostgreSQL and Redis reachable).
- **Hardened pods.** Non-root (UID 65532), a read-only root filesystem,
  all capabilities dropped, seccomp `RuntimeDefault`, and no service-account
  token mounted.
- **Background jobs.** They run in the API pods by default. Set
  `worker.enabled=true` to run them as a separate Deployment
  (`og-auth worker`).
- **Metrics.** Served on container port `metrics` (9090), not exposed
  through the Service or Ingress.
- **Ingress.** The nginx annotations disable buffering for the revocation
  stream (Server-Sent Events). Adapt them for other controllers.

Set `config.trustedProxies` to your load balancer's range. Otherwise every
request appears to come from the load balancer, and all users share one
rate-limit bucket.

CI installs the chart on a kind cluster on every change, then checks
readiness, the JWKS, the dashboard and an upgrade.
