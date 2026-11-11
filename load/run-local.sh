#!/usr/bin/env bash
# Runs the k6 scenarios against a local Og-Auth: PostgreSQL and Redis in
# Docker, the server binary pinned to SERVER_CPUS (default 0-3, the PRD's
# "4 vCPU node"). One stack and one set of seeded users serve every
# scenario in a run. Results go to load/results/.
#
#   make build && load/run-local.sh               # jwks, refresh, signin
#   load/run-local.sh refresh                     # one scenario
#   ARGON2=cheap load/run-local.sh signin         # without argon2's cost
#   PG_TMPFS=0 load/run-local.sh refresh          # PostgreSQL data on disk
#   PG_STATS=1 load/run-local.sh refresh          # per-query database cost
#   DUMP_AFTER=30 load/run-local.sh refresh       # goroutine dump at 30 s
#
# By default PostgreSQL keeps its data in RAM (tmpfs), so the numbers are
# Og-Auth's, not the local disk's: a laptop's Docker volume can take
# hundreds of milliseconds per commit, a managed database a few.
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ $# -gt 0 ]]; then scenarios=("$@"); else scenarios=(jwks refresh signin); fi
cpus=${SERVER_CPUS:-0-3}
users=${USERS:-5000}
argon2=${ARGON2:-production}
out=load/results
mkdir -p "$out"

# Host networking: Docker's userland port proxy otherwise becomes the
# bottleneck (one process relaying every query), measuring Docker, not us.
pgport=${PG_PORT:-15432} redisport=${REDIS_PORT:-16379}
pgdata=()
if [[ "${PG_TMPFS:-1}" == 1 ]]; then pgdata=(--tmpfs /var/lib/postgresql/data:rw,size=2g); fi
pgextra=()
if [[ "${PG_STATS:-0}" == 1 ]]; then pgextra=(-c shared_preload_libraries=pg_stat_statements); fi
pg=$(docker run -d --rm --network host "${pgdata[@]}" -e POSTGRES_USER=ogauth -e POSTGRES_PASSWORD=ogauth -e POSTGRES_DB=ogauth postgres:17-alpine \
  -c port="$pgport" -c listen_addresses=127.0.0.1 -c max_connections=200 -c shared_buffers=512MB -c synchronous_commit=on \
  "${pgextra[@]}" ${PG_ARGS:-})
redis=$(docker run -d --rm --network host redis:7-alpine --port "$redisport" --bind 127.0.0.1)
server=""
psql() { docker exec -i "$pg" psql -h 127.0.0.1 -p "$pgport" -U ogauth -d ogauth -v ON_ERROR_STOP=1 "$@"; }
cleanup() {
  [[ -n "$server" ]] && kill "$server" 2>/dev/null || true
  if [[ "${PG_STATS:-0}" == 1 ]]; then
    psql -P pager=off -c "select calls, round(total_exec_time::numeric) as total_ms, round(mean_exec_time::numeric, 3) as mean_ms,
      left(regexp_replace(query, '\s+', ' ', 'g'), 110) as query from pg_stat_statements order by total_exec_time desc limit 25" \
      > "$out/pg-statements.txt" 2>&1 || true
  fi
  docker logs "$pg" > "$out/postgres.log" 2>&1 || true
  docker rm -f "$pg" "$redis" >/dev/null 2>&1 || true
}
trap cleanup EXIT

until docker exec "$pg" pg_isready -h 127.0.0.1 -p "$pgport" -U ogauth -q 2>/dev/null; do sleep 0.5; done
sleep 2 # the image restarts postgres once after init

export OGAUTH_ENV=development
export OGAUTH_MASTER_KEY=MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=
export OGAUTH_SERVER_ADDR=127.0.0.1:18080
export OGAUTH_SERVER_PUBLIC_URL=http://localhost:18080
export OGAUTH_DATABASE_URL="postgres://ogauth:ogauth@127.0.0.1:$pgport/ogauth?sslmode=disable"
export OGAUTH_DATABASE_MAX_CONNS=${DB_CONNS:-40}
export OGAUTH_REDIS_URL="redis://127.0.0.1:$redisport/0"
export OGAUTH_SECURITY_BREACH_CHECK=off
export OGAUTH_SECURITY_TRUSTED_PROXIES=127.0.0.1/32
export OGAUTH_LOG_LEVEL=warn
if [[ "$argon2" == cheap ]]; then
  export OGAUTH_SECURITY_ARGON2_MEMORY_KIB=1024 OGAUTH_SECURITY_ARGON2_ITERATIONS=1 OGAUTH_SECURITY_ARGON2_PARALLELISM=1
fi

./bin/og-auth migrate up >/dev/null
if [[ "${PG_STATS:-0}" == 1 ]]; then psql -qc "create extension if not exists pg_stat_statements" >/dev/null; fi
OGAUTH_ADMIN_PASSWORD=load-test-passphrase-1 ./bin/og-auth admin create -email load-operator@example.com >/dev/null
taskset -c "$cpus" ./bin/og-auth serve > "$out/server.log" 2>&1 &
server=$!
until curl -fs http://localhost:18080/readyz >/dev/null; do sleep 0.3; done

# --- seed once: an app, then $users users copied from one template ----------
started=$(date +%s)
password=load-test-user-pass-1
app_id=$(python3 load/seed.py http://localhost:18080 load-operator@example.com load-test-passphrase-1 load-template@example.com "$password")
psql -q <<SQL
WITH t AS (
  SELECT u.project_id, c.hash, c.algorithm, c.params
  FROM users u JOIN password_credentials c ON c.user_id = u.id
  WHERE u.email = 'load-template@example.com'
), new_users AS (
  INSERT INTO users (id, project_id, email, email_verified_at, status)
  SELECT gen_random_uuid(), t.project_id, 'load-' || g || '@example.com', now(), 'active'
  FROM t, generate_series(0, $users - 1) g
  RETURNING id
)
INSERT INTO password_credentials (user_id, hash, algorithm, params)
SELECT new_users.id, t.hash, t.algorithm, t.params FROM new_users, t;
SQL
echo "seeded $users users in $(( $(date +%s) - started )) s"

if [[ -n "${DUMP_AFTER:-}" ]]; then
  (sleep "$DUMP_AFTER"; kill -QUIT "$server" 2>/dev/null || true) &
fi

for s in "${scenarios[@]}"; do
  echo "=== $s (server on CPUs $cpus, argon2 $argon2, postgres data on $([[ "${PG_TMPFS:-1}" == 1 ]] && echo tmpfs || echo disk))"
  k6 run --quiet --summary-export "$out/$s-$argon2.json" -e OGAUTH_URL=http://localhost:18080 \
    -e APP_ID="$app_id" -e USERS="$users" -e ARGON2="$argon2" "load/$s.js" || true
done
