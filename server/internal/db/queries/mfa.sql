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
UPDATE mfa_factors SET verified_at = @now
WHERE id = @id AND verified_at IS NULL
RETURNING *;

-- name: MarkMfaFactorUsed :exec
UPDATE mfa_factors SET last_used_at = @last_used_at WHERE id = @id;

-- name: UpdateMfaFactorSecret :exec
UPDATE mfa_factors SET secret_encrypted = @secret_encrypted, last_used_at = sqlc.narg('last_used_at') WHERE id = @id;

-- name: DeleteMfaFactor :execrows
DELETE FROM mfa_factors WHERE id = @id AND user_id = @user_id;

-- name: DeleteMfaFactorsByType :exec
DELETE FROM mfa_factors WHERE user_id = @user_id AND type = @type;

-- name: DeleteUnverifiedTotpFactors :exec
DELETE FROM mfa_factors WHERE user_id = @user_id AND type = 'totp' AND verified_at IS NULL;

-- name: CountPasskeys :one
SELECT count(*) FROM mfa_factors WHERE user_id = @user_id AND type = 'webauthn' AND verified_at IS NOT NULL;

-- name: CreatePasskey :one
INSERT INTO mfa_factors (id, user_id, type, public_key, credential_id, sign_count, name, verified_at, created_at)
VALUES (@id, @user_id, 'webauthn', @public_key, @credential_id, @sign_count, @name, @now, @now)
RETURNING *;

-- name: GetPasskeyByCredentialID :one
-- A passkey only signs in to apps of its user's project.
SELECT f.* FROM mfa_factors f JOIN users u ON u.id = f.user_id
WHERE f.credential_id = @credential_id AND f.type = 'webauthn' AND u.project_id = @project_id;

-- name: ListPasskeys :many
SELECT * FROM mfa_factors WHERE user_id = @user_id AND type = 'webauthn' ORDER BY created_at;

-- name: UpdatePasskeyUse :exec
UPDATE mfa_factors SET public_key = @public_key, sign_count = @sign_count, last_used_at = @now WHERE id = @id;

-- name: CountSecondFactors :one
SELECT count(*) FILTER (WHERE type = 'totp') AS totp, count(*) FILTER (WHERE type = 'webauthn') AS webauthn
FROM mfa_factors WHERE user_id = @user_id AND verified_at IS NOT NULL;
