-- name: LockSigningKeys :exec
-- Serialises key bootstrap and rotation across API nodes for the duration of
-- the surrounding transaction.
SELECT pg_advisory_xact_lock(@lock_id::bigint);

-- name: InsertSigningKey :exec
INSERT INTO signing_keys (kid, alg, private_key_encrypted, public_jwk, status, created_at, activated_at)
VALUES (@kid, @alg, @private_key_encrypted, @public_jwk, @status, @created_at, @activated_at);

-- name: GetSigningKeyByStatus :one
SELECT * FROM signing_keys WHERE status = @status LIMIT 1;

-- name: ListPublishedSigningKeys :many
-- Keys that belong in the JWKS: the active key, its successor, and retired
-- keys whose tokens may still be live. Revoked keys are never published.
SELECT kid, alg, public_jwk, status
FROM signing_keys
WHERE status IN ('active', 'next')
   OR (status = 'retired' AND retired_at > @retired_after)
ORDER BY created_at DESC;

-- name: RetireActiveSigningKey :execrows
UPDATE signing_keys SET status = 'retired', retired_at = @retired_at WHERE status = 'active';

-- name: ActivateNextSigningKey :one
UPDATE signing_keys SET status = 'active', activated_at = @activated_at WHERE status = 'next'
RETURNING kid;

-- name: ListSigningKeys :many
SELECT kid, alg, status, created_at, activated_at, retired_at, revoked_at FROM signing_keys ORDER BY created_at DESC;

-- name: RevokeSigningKey :execrows
UPDATE signing_keys SET status = 'revoked', revoked_at = @now WHERE kid = @kid AND status <> 'revoked';

-- name: ListRevokedKeysSince :many
SELECT kid, revoked_at FROM signing_keys WHERE status = 'revoked' AND revoked_at >= @since;
