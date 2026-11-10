-- name: CreateMfaFactor :one
INSERT INTO mfa_factors (id, user_id, type, secret_encrypted, name, verified_at, created_at)
VALUES (@id, @user_id, @type, @secret_encrypted, @name, @verified_at, @now)
RETURNING *;

-- name: GetMfaFactor :one
SELECT * FROM mfa_factors WHERE id = @id AND user_id = @user_id;

-- name: GetMfaFactorForUpdate :one
SELECT * FROM mfa_factors WHERE id = @id AND user_id = @user_id FOR UPDATE;

-- name: ListMfaFactors :many
SELECT * FROM mfa_factors WHERE user_id = @user_id ORDER BY created_at;

-- name: ListVerifiedMfaFactorsForUpdate :many
SELECT * FROM mfa_factors
WHERE user_id = @user_id AND type = @type AND verified_at IS NOT NULL
ORDER BY created_at
FOR UPDATE;

-- name: CountVerifiedTotpFactors :one
SELECT count(*) FROM mfa_factors WHERE user_id = @user_id AND type = 'totp' AND verified_at IS NOT NULL;

-- name: MarkMfaFactorVerified :one
UPDATE mfa_factors SET verified_at = @now, last_used_at = @now, failed_attempts = 0
WHERE id = @id AND verified_at IS NULL
RETURNING *;

-- name: MarkMfaFactorUsed :exec
UPDATE mfa_factors SET last_used_at = @now, failed_attempts = 0 WHERE id = @id;

-- name: IncrementMfaFactorFailures :exec
UPDATE mfa_factors SET failed_attempts = failed_attempts + 1 WHERE id = @id;

-- name: UpdateMfaFactorSecret :exec
UPDATE mfa_factors SET secret_encrypted = @secret_encrypted, last_used_at = sqlc.narg('last_used_at') WHERE id = @id;

-- name: DeleteMfaFactor :execrows
DELETE FROM mfa_factors WHERE id = @id AND user_id = @user_id;

-- name: DeleteMfaFactorsByType :exec
DELETE FROM mfa_factors WHERE user_id = @user_id AND type = @type;

-- name: DeleteUnverifiedTotpFactors :exec
DELETE FROM mfa_factors WHERE user_id = @user_id AND type = 'totp' AND verified_at IS NULL;
