-- name: CreateUser :one
INSERT INTO users (id, email, email_verified_at, phone, display_name, avatar_url, locale, status,
                   public_metadata, private_metadata, server_metadata, created_at, updated_at)
VALUES (@id, @email, @email_verified_at, @phone, @display_name, @avatar_url, @locale, @status,
        @public_metadata, @private_metadata, @server_metadata, @now, @now)
RETURNING *;

-- name: GetUser :one
SELECT * FROM users WHERE id = @id;

-- name: GetUserForUpdate :one
SELECT * FROM users WHERE id = @id FOR UPDATE;

-- name: GetLiveUserByEmail :one
SELECT * FROM users WHERE email = @email AND deleted_at IS NULL;

-- name: UpdateUser :one
UPDATE users SET
    email             = CASE WHEN @set_email::bool THEN @email ELSE email END,
    email_verified_at = CASE WHEN @set_email_verified_at::bool THEN sqlc.narg('email_verified_at') ELSE email_verified_at END,
    phone             = CASE WHEN @set_phone::bool THEN sqlc.narg('phone') ELSE phone END,
    display_name      = CASE WHEN @set_display_name::bool THEN sqlc.narg('display_name') ELSE display_name END,
    avatar_url        = CASE WHEN @set_avatar_url::bool THEN sqlc.narg('avatar_url') ELSE avatar_url END,
    locale            = CASE WHEN @set_locale::bool THEN sqlc.narg('locale') ELSE locale END,
    status            = CASE WHEN @set_status::bool THEN @status ELSE status END,
    public_metadata   = CASE WHEN @set_public_metadata::bool THEN @public_metadata ELSE public_metadata END,
    private_metadata  = CASE WHEN @set_private_metadata::bool THEN @private_metadata ELSE private_metadata END,
    server_metadata   = CASE WHEN @set_server_metadata::bool THEN @server_metadata ELSE server_metadata END,
    updated_at        = @now
WHERE id = @id AND deleted_at IS NULL
RETURNING *;

-- name: MarkUserEmailVerified :one
UPDATE users SET
    email_verified_at = @now,
    status = CASE WHEN status = 'unverified' THEN 'active' ELSE status END,
    updated_at = @now
WHERE id = @id AND deleted_at IS NULL
RETURNING *;

-- name: SoftDeleteUser :execrows
UPDATE users SET status = 'deleted', deleted_at = @now, updated_at = @now
WHERE id = @id AND deleted_at IS NULL;

-- name: HardDeleteUser :execrows
DELETE FROM users WHERE id = @id;

-- name: SetUserTokensValidAfter :exec
UPDATE users SET tokens_valid_after = @tokens_valid_after WHERE id = @id;

-- name: SetUserAdminRole :exec
UPDATE users SET admin_role = sqlc.narg('admin_role'), updated_at = @now WHERE id = @id;

-- name: ListUsers :many
-- Keyset pagination, newest first. Deleted users appear only when asked for.
SELECT u.* FROM users u
WHERE (CASE WHEN sqlc.narg('status')::text IS NULL THEN u.deleted_at IS NULL ELSE u.status = sqlc.narg('status') END)
  AND (sqlc.narg('exact_id')::uuid IS NULL OR u.id = sqlc.narg('exact_id'))
  AND (sqlc.narg('email_prefix')::text IS NULL OR lower(u.email::text) LIKE sqlc.narg('email_prefix') || '%')
  AND (sqlc.narg('provider')::text IS NULL OR EXISTS (
        SELECT 1 FROM identities i WHERE i.user_id = u.id AND i.provider = sqlc.narg('provider')))
  AND (sqlc.narg('created_after')::timestamptz IS NULL OR u.created_at >= sqlc.narg('created_after'))
  AND (sqlc.narg('created_before')::timestamptz IS NULL OR u.created_at < sqlc.narg('created_before'))
  AND (sqlc.narg('cursor_created_at')::timestamptz IS NULL
       OR (u.created_at, u.id) < (sqlc.narg('cursor_created_at'), sqlc.narg('cursor_id')::uuid))
ORDER BY u.created_at DESC, u.id DESC
LIMIT @lim;

-- name: ListUserRevocationsSince :many
SELECT id, tokens_valid_after FROM users
WHERE tokens_valid_after IS NOT NULL AND tokens_valid_after >= @since
ORDER BY tokens_valid_after;

-- name: CreateIdentity :one
INSERT INTO identities (id, user_id, provider, provider_subject, provider_email, raw_profile, created_at, updated_at)
VALUES (@id, @user_id, @provider, @provider_subject, @provider_email, @raw_profile, @now, @now)
RETURNING *;

-- name: GetIdentityByProviderSubject :one
SELECT * FROM identities WHERE provider = @provider AND provider_subject = @provider_subject;

-- name: ListIdentitiesByUser :many
SELECT * FROM identities WHERE user_id = @user_id ORDER BY created_at;

-- name: UpsertPasswordCredential :exec
INSERT INTO password_credentials (user_id, hash, algorithm, params, created_at, updated_at)
VALUES (@user_id, @hash, @algorithm, @params, @now, @now)
ON CONFLICT (user_id) DO UPDATE
SET hash = EXCLUDED.hash, algorithm = EXCLUDED.algorithm, params = EXCLUDED.params, updated_at = EXCLUDED.updated_at;

-- name: GetPasswordCredential :one
SELECT * FROM password_credentials WHERE user_id = @user_id;
