-- Signing keys come in rings: project_id NULL is the shared ring; a
-- project with its own issuer has its own (GAP-022). @ring is NULL for the
-- shared ring.

-- name: LockSigningKeys :exec
-- Serialises key bootstrap and rotation across API nodes for the duration of
-- the surrounding transaction.
SELECT pg_advisory_xact_lock(@lock_id::bigint);

-- name: InsertSigningKey :exec
INSERT INTO signing_keys (kid, alg, private_key_encrypted, public_jwk, status, created_at, activated_at, project_id)
VALUES (@kid, @alg, @private_key_encrypted, @public_jwk, @status, @created_at, @activated_at, sqlc.narg('ring'));

-- name: GetSigningKeyByStatus :one
SELECT * FROM signing_keys WHERE status = @status AND project_id IS NOT DISTINCT FROM sqlc.narg('ring')::uuid LIMIT 1;

-- name: ListPublishedSigningKeys :many
-- Keys that belong in a JWKS, for every ring: the active key, its
-- successor, and retired keys whose tokens may still be live. Revoked keys
-- are never published.
SELECT kid, alg, public_jwk, status, project_id
FROM signing_keys
WHERE status IN ('active', 'next')
   OR (status = 'retired' AND retired_at > @retired_after)
ORDER BY created_at DESC;

-- name: ListActiveKeyRings :many
-- The rings that have an active key (NULL is the shared ring).
SELECT project_id FROM signing_keys WHERE status = 'active';

-- name: RetireActiveSigningKey :execrows
UPDATE signing_keys SET status = 'retired', retired_at = @retired_at
WHERE status = 'active' AND project_id IS NOT DISTINCT FROM sqlc.narg('ring')::uuid;

-- name: ActivateNextSigningKey :one
UPDATE signing_keys SET status = 'active', activated_at = @activated_at
WHERE status = 'next' AND project_id IS NOT DISTINCT FROM sqlc.narg('ring')::uuid
RETURNING kid;

-- name: ListSigningKeys :many
SELECT kid, alg, status, created_at, activated_at, retired_at, revoked_at FROM signing_keys
WHERE project_id IS NOT DISTINCT FROM sqlc.narg('ring')::uuid
ORDER BY created_at DESC;

-- name: GetSigningKeyRing :one
SELECT project_id FROM signing_keys WHERE kid = @kid;

-- name: RevokeSigningKey :execrows
UPDATE signing_keys SET status = 'revoked', revoked_at = @now WHERE kid = @kid AND status <> 'revoked';

-- name: ListRevokedKeysSince :many
SELECT kid, revoked_at FROM signing_keys WHERE status = 'revoked' AND revoked_at >= @since;
