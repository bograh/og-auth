#!/usr/bin/env bash
# Installs the chart into a kind cluster against throwaway PostgreSQL and
# Redis, and checks the API becomes ready and serves the dashboard.
# Usage: deploy/helm/test-install.sh <image:tag>   (image already loaded into kind)
set -euo pipefail
IMAGE="${1:?image required}"
HELM="${HELM:-helm}"
KUBECTL="${KUBECTL:-kubectl}"
NS=og-auth-test
CHART="$(dirname "$0")/og-auth"

$KUBECTL create namespace "$NS" --dry-run=client -o yaml | $KUBECTL apply -f -
$KUBECTL -n "$NS" apply -f "$CHART/ci/deps.yaml"
$KUBECTL -n "$NS" rollout status deploy/postgres --timeout=180s
$KUBECTL -n "$NS" rollout status deploy/redis --timeout=180s

$KUBECTL -n "$NS" create secret generic og-auth \
  --from-literal=OGAUTH_MASTER_KEY="$(openssl rand -base64 32)" \
  --from-literal=OGAUTH_DATABASE_URL="postgres://ogauth:ogauth@postgres:5432/ogauth?sslmode=disable" \
  --from-literal=OGAUTH_REDIS_URL="redis://redis:6379/0" \
  --dry-run=client -o yaml | $KUBECTL apply -f -

$HELM upgrade --install og-auth "$CHART" -n "$NS" --wait --timeout 5m \
  --set image.repository="${IMAGE%:*}" --set image.tag="${IMAGE##*:}" --set image.pullPolicy=Never \
  --set config.env=development --set config.publicUrl=http://localhost:18080 \
  --set worker.enabled=true --set replicaCount=2

# port-forward pins one pod, so reconnect after anything that replaces pods.
PF=""
forward() {
  [ -n "$PF" ] && kill "$PF" 2>/dev/null || true
  $KUBECTL -n "$NS" port-forward svc/og-auth 18080:80 >/dev/null 2>&1 &
  PF=$!
  for _ in $(seq 1 30); do curl -fsS localhost:18080/healthz >/dev/null 2>&1 && return; sleep 1; done
  echo "port-forward did not come up" >&2
  return 1
}
trap '[ -n "$PF" ] && kill $PF 2>/dev/null || true' EXIT

forward
curl -fsS localhost:18080/readyz | grep -q '"status":"ok"'
curl -fsS localhost:18080/.well-known/jwks.json | grep -q '"keys"'
curl -fsS localhost:18080/dashboard/ | grep -q '<div id="root">'

# An upgrade runs the migration hook again and rolls the pods.
$HELM upgrade og-auth "$CHART" -n "$NS" --wait --timeout 5m --reuse-values --set config.logLevel=debug
$KUBECTL -n "$NS" rollout status deploy/og-auth --timeout=180s
forward
curl -fsS localhost:18080/readyz | grep -q '"status":"ok"'
# The worker runs as its own Deployment and is healthy.
$KUBECTL -n "$NS" rollout status deploy/og-auth-worker --timeout=120s
echo "chart install test passed"
