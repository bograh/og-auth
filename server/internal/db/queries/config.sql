-- name: CreateApp :one
INSERT INTO apps (id, name, type, redirect_uris, allowed_origins, token_settings, app_url, created_at, updated_at)
VALUES (@id, @name, @type, @redirect_uris, @allowed_origins, @token_settings, @app_url, @now, @now)
RETURNING *;

-- name: UpsertApp :one
INSERT INTO apps (id, name, type, redirect_uris, allowed_origins, token_settings, app_url, created_at, updated_at)
VALUES (@id, @name, @type, @redirect_uris, @allowed_origins, @token_settings, @app_url, @now, @now)
ON CONFLICT (id) DO UPDATE
SET redirect_uris = EXCLUDED.redirect_uris, allowed_origins = EXCLUDED.allowed_origins,
    app_url = EXCLUDED.app_url, updated_at = EXCLUDED.updated_at
RETURNING *;

-- name: GetApp :one
SELECT * FROM apps WHERE id = @id;

-- name: ListApps :many
SELECT * FROM apps ORDER BY created_at;

-- name: UpdateApp :one
UPDATE apps SET
    name            = COALESCE(sqlc.narg('name'), name),
    redirect_uris   = COALESCE(sqlc.narg('redirect_uris')::text[], redirect_uris),
    allowed_origins = COALESCE(sqlc.narg('allowed_origins')::text[], allowed_origins),
    token_settings  = COALESCE(sqlc.narg('token_settings')::jsonb, token_settings),
    app_url         = CASE WHEN @set_app_url::bool THEN sqlc.narg('app_url') ELSE app_url END,
    updated_at      = @now
WHERE id = @id
RETURNING *;

-- name: DeleteApp :execrows
DELETE FROM apps WHERE id = @id;

-- name: ListAllowedOrigins :many
SELECT DISTINCT unnest(allowed_origins)::text AS origin FROM apps;

-- name: CreateOAuthProvider :one
INSERT INTO oauth_providers (id, type, client_id, client_secret_encrypted, scopes, enabled, created_at, updated_at)
VALUES (@id, @type, @client_id, @client_secret_encrypted, @scopes, @enabled, @now, @now)
RETURNING *;

-- name: GetOAuthProvider :one
SELECT * FROM oauth_providers WHERE id = @id;

-- name: GetOAuthProviderByType :one
SELECT * FROM oauth_providers WHERE type = @type;

-- name: ListOAuthProviders :many
SELECT * FROM oauth_providers ORDER BY created_at;

-- name: UpdateOAuthProvider :one
UPDATE oauth_providers SET
    client_id               = COALESCE(sqlc.narg('client_id'), client_id),
    client_secret_encrypted = COALESCE(sqlc.narg('client_secret_encrypted'), client_secret_encrypted),
    scopes                  = COALESCE(sqlc.narg('scopes')::text[], scopes),
    enabled                 = COALESCE(sqlc.narg('enabled'), enabled),
    updated_at              = @now
WHERE id = @id
RETURNING *;

-- name: DeleteOAuthProvider :execrows
DELETE FROM oauth_providers WHERE id = @id;

-- name: CreateApiKey :one
INSERT INTO api_keys (id, name, prefix, key_hash, scopes, expires_at, created_at)
VALUES (@id, @name, @prefix, @key_hash, @scopes, @expires_at, @now)
RETURNING *;

-- name: GetApiKey :one
SELECT * FROM api_keys WHERE id = @id;

-- name: GetApiKeyByPrefix :one
SELECT * FROM api_keys WHERE prefix = @prefix;

-- name: ListApiKeys :many
SELECT * FROM api_keys ORDER BY created_at DESC;

-- name: RevokeApiKey :execrows
UPDATE api_keys SET revoked_at = @now WHERE id = @id AND revoked_at IS NULL;

-- name: TouchApiKey :exec
UPDATE api_keys SET last_used_at = @now WHERE id = @id;

-- name: InsertAuditEvent :exec
INSERT INTO audit_events (id, occurred_at, actor_type, actor_id, action, target_type, target_id,
                          ip, user_agent, request_id, result, details)
VALUES (@id, @occurred_at, @actor_type, @actor_id, @action, @target_type, @target_id,
        @ip, @user_agent, @request_id, @result, @details);

-- name: ListAuditEvents :many
SELECT * FROM audit_events
WHERE (sqlc.narg('actor_id')::text IS NULL OR actor_id = sqlc.narg('actor_id'))
  AND (sqlc.narg('target_id')::text IS NULL OR target_id = sqlc.narg('target_id'))
  AND (sqlc.narg('action')::text IS NULL OR action = sqlc.narg('action'))
  AND (sqlc.narg('result')::text IS NULL OR result = sqlc.narg('result'))
  AND (sqlc.narg('since')::timestamptz IS NULL OR occurred_at >= sqlc.narg('since'))
  AND (sqlc.narg('until')::timestamptz IS NULL OR occurred_at < sqlc.narg('until'))
  AND (sqlc.narg('cursor_occurred_at')::timestamptz IS NULL
       OR (occurred_at, id) < (sqlc.narg('cursor_occurred_at'), sqlc.narg('cursor_id')::uuid))
ORDER BY occurred_at DESC, id DESC
LIMIT @lim;

-- name: EnsureAuditPartition :exec
SELECT audit_events_ensure_partition(@month::date);
