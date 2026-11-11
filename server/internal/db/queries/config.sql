-- name: CreateApp :one
INSERT INTO apps (id, project_id, name, type, redirect_uris, allowed_origins, token_settings, app_url,
                  max_sessions, session_limit_policy, mfa_policy, audience, allowed_scopes, created_at, updated_at)
VALUES (@id, @project_id, @name, @type, @redirect_uris, @allowed_origins, @token_settings, @app_url,
        sqlc.narg('max_sessions'), COALESCE(sqlc.narg('session_limit_policy'), 'evict_oldest'),
        COALESCE(sqlc.narg('mfa_policy'), 'optional'), sqlc.narg('audience'), @allowed_scopes, @now, @now)
RETURNING *;

-- name: UpsertApp :one
-- Built-in apps (the dashboard). The project never changes on conflict.
INSERT INTO apps (id, project_id, name, type, redirect_uris, allowed_origins, token_settings, app_url, created_at, updated_at)
VALUES (@id, @project_id, @name, @type, @redirect_uris, @allowed_origins, @token_settings, @app_url, @now, @now)
ON CONFLICT (id) DO UPDATE
SET redirect_uris = EXCLUDED.redirect_uris, allowed_origins = EXCLUDED.allowed_origins,
    app_url = EXCLUDED.app_url, updated_at = EXCLUDED.updated_at
RETURNING *;

-- name: GetApp :one
-- Public flows start from an app ID, and the app decides the project. Admin
-- paths use GetProjectApp.
SELECT * FROM apps WHERE id = @id;

-- name: GetProjectApp :one
SELECT * FROM apps WHERE id = @id AND project_id = @project_id;

-- name: ListApps :many
SELECT * FROM apps WHERE project_id = @project_id ORDER BY created_at;

-- name: UpdateApp :one
UPDATE apps SET
    name            = COALESCE(sqlc.narg('name'), name),
    redirect_uris   = COALESCE(sqlc.narg('redirect_uris')::text[], redirect_uris),
    allowed_origins = COALESCE(sqlc.narg('allowed_origins')::text[], allowed_origins),
    token_settings  = COALESCE(sqlc.narg('token_settings')::jsonb, token_settings),
    app_url         = CASE WHEN @set_app_url::bool THEN sqlc.narg('app_url') ELSE app_url END,
    max_sessions    = CASE WHEN @set_max_sessions::bool THEN sqlc.narg('max_sessions')::integer ELSE max_sessions END,
    session_limit_policy = COALESCE(sqlc.narg('session_limit_policy'), session_limit_policy),
    mfa_policy      = COALESCE(sqlc.narg('mfa_policy'), mfa_policy),
    audience        = CASE WHEN @set_audience::bool THEN sqlc.narg('audience') ELSE audience END,
    allowed_scopes  = COALESCE(sqlc.narg('allowed_scopes')::text[], allowed_scopes),
    updated_at      = @now
WHERE id = @id AND project_id = @project_id
RETURNING *;

-- name: DeleteApp :execrows
DELETE FROM apps WHERE id = @id AND project_id = @project_id;

-- name: ListAllowedOrigins :many
-- First-party apps only: these origins get credentialed CORS. Relying
-- parties (oidc) reach only the public protocol endpoints.
SELECT DISTINCT unnest(allowed_origins)::text AS origin FROM apps WHERE type <> 'oidc';

-- name: CreateOAuthProvider :one
INSERT INTO oauth_providers (id, project_id, type, client_id, client_secret_encrypted, scopes, enabled,
                             slug, name, issuer, settings, created_at, updated_at)
VALUES (@id, @project_id, @type, @client_id, @client_secret_encrypted, @scopes, @enabled,
        sqlc.narg('slug'), sqlc.narg('name'), sqlc.narg('issuer'), @settings, @now, @now)
RETURNING *;

-- name: GetOAuthProvider :one
SELECT * FROM oauth_providers WHERE id = @id AND project_id = @project_id;

-- name: GetOAuthProviderByType :one
SELECT * FROM oauth_providers WHERE project_id = @project_id AND type = @type;

-- name: GetOAuthProviderByKey :one
-- A built-in provider by type, or a generic OIDC provider by slug.
SELECT * FROM oauth_providers
WHERE project_id = @project_id AND ((type <> 'oidc' AND type = @key) OR (type = 'oidc' AND slug = @key));

-- name: ListOAuthProviders :many
SELECT * FROM oauth_providers WHERE project_id = @project_id ORDER BY created_at;

-- name: UpdateOAuthProvider :one
UPDATE oauth_providers SET
    client_id               = COALESCE(sqlc.narg('client_id'), client_id),
    client_secret_encrypted = COALESCE(sqlc.narg('client_secret_encrypted'), client_secret_encrypted),
    scopes                  = COALESCE(sqlc.narg('scopes')::text[], scopes),
    enabled                 = COALESCE(sqlc.narg('enabled'), enabled),
    name                    = COALESCE(sqlc.narg('name'), name),
    issuer                  = COALESCE(sqlc.narg('issuer'), issuer),
    settings                = COALESCE(sqlc.narg('settings')::jsonb, settings),
    updated_at              = @now
WHERE id = @id AND project_id = @project_id
RETURNING *;

-- name: DeleteOAuthProvider :execrows
DELETE FROM oauth_providers WHERE id = @id AND project_id = @project_id;

-- name: CreateApiKey :one
INSERT INTO api_keys (id, project_id, name, prefix, key_hash, scopes, expires_at, created_at)
VALUES (@id, @project_id, @name, @prefix, @key_hash, @scopes, @expires_at, @now)
RETURNING *;

-- name: GetApiKey :one
SELECT * FROM api_keys WHERE id = @id AND project_id = @project_id;

-- name: GetApiKeyByPrefix :one
SELECT * FROM api_keys WHERE prefix = @prefix;

-- name: ListApiKeys :many
SELECT * FROM api_keys WHERE project_id = @project_id ORDER BY created_at DESC;

-- name: RevokeApiKey :execrows
UPDATE api_keys SET revoked_at = @now WHERE id = @id AND project_id = @project_id AND revoked_at IS NULL;

-- name: TouchApiKey :exec
UPDATE api_keys SET last_used_at = @now WHERE id = @id;

-- name: InsertAuditEvent :exec
INSERT INTO audit_events (id, project_id, occurred_at, actor_type, actor_id, action, target_type, target_id,
                          ip, user_agent, request_id, result, details)
VALUES (@id, sqlc.narg('project_id'), @occurred_at, @actor_type, @actor_id, @action, @target_type, @target_id,
        @ip, @user_agent, @request_id, @result, @details);

-- name: ListAuditEvents :many
-- Instance-level events (project_id NULL) are listed only when asked for.
SELECT * FROM audit_events
WHERE (CASE WHEN @instance::bool THEN project_id IS NULL ELSE project_id = @project_id::uuid END)
  AND (sqlc.narg('actor_id')::text IS NULL OR actor_id = sqlc.narg('actor_id'))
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

-- name: CreateProject :one
INSERT INTO projects (id, slug, name, created_at, updated_at) VALUES (@id, @slug, @name, @now, @now)
RETURNING *;

-- name: GetProject :one
SELECT * FROM projects WHERE id = @id;

-- name: GetProjectBySlug :one
SELECT * FROM projects WHERE slug = @slug;

-- name: ListProjects :many
SELECT * FROM projects ORDER BY created_at;

-- name: UpdateProject :one
UPDATE projects SET name = COALESCE(sqlc.narg('name'), name), updated_at = @now WHERE id = @id
RETURNING *;

-- name: DeleteProject :execrows
-- Cascades to everything the project owns.
DELETE FROM projects WHERE id = @id;

-- name: SetProjectPortal :one
UPDATE projects SET portal_app_id = sqlc.narg('portal_app_id'), updated_at = @now WHERE id = @id
RETURNING *;

-- name: SetAppClientSecret :exec
UPDATE apps SET client_secret_hash = sqlc.narg('client_secret_hash'), updated_at = @now
WHERE id = @id AND project_id = @project_id;

-- name: UpsertOAuthConsent :exec
INSERT INTO oauth_consents (project_id, user_id, app_id, scopes, created_at, updated_at)
VALUES (@project_id, @user_id, @app_id, @scopes, @now, @now)
ON CONFLICT (user_id, app_id) DO UPDATE SET scopes = EXCLUDED.scopes, updated_at = EXCLUDED.updated_at;

-- name: GetOAuthConsent :one
SELECT * FROM oauth_consents WHERE user_id = @user_id AND app_id = @app_id;

-- name: ListOAuthConsents :many
SELECT c.app_id, c.scopes, c.created_at, c.updated_at, a.name AS app_name
FROM oauth_consents c JOIN apps a ON a.id = c.app_id
WHERE c.user_id = @user_id
ORDER BY c.updated_at DESC;

-- name: DeleteOAuthConsent :execrows
DELETE FROM oauth_consents WHERE user_id = @user_id AND app_id = @app_id;

-- name: RevokeUserAppSessions :many
-- Withdrawing consent signs the relying party out.
UPDATE sessions SET revoked_at = @now, revoked_reason = @reason
WHERE user_id = @user_id AND app_id = @app_id AND revoked_at IS NULL
RETURNING id;

-- name: CreateSAMLConnection :one
INSERT INTO saml_connections (id, project_id, name, idp_entity_id, idp_sso_url, idp_certificates, email_attribute,
                              org_id, default_role_id, enabled, enforce, groups_attribute, group_roles, created_at, updated_at)
VALUES (@id, @project_id, @name, @idp_entity_id, @idp_sso_url, @idp_certificates, sqlc.narg('email_attribute'),
        sqlc.narg('org_id'), sqlc.narg('default_role_id'), @enabled, @enforce, sqlc.narg('groups_attribute'), @group_roles, @now, @now)
RETURNING *;

-- name: UpdateSAMLConnection :one
UPDATE saml_connections SET
    name = @name, idp_entity_id = @idp_entity_id, idp_sso_url = @idp_sso_url, idp_certificates = @idp_certificates,
    email_attribute = sqlc.narg('email_attribute'), org_id = sqlc.narg('org_id'),
    default_role_id = sqlc.narg('default_role_id'), enabled = @enabled, enforce = @enforce,
    groups_attribute = sqlc.narg('groups_attribute'), group_roles = @group_roles, updated_at = @now
WHERE id = @id AND project_id = @project_id
RETURNING *;

-- name: GetSAMLConnection :one
SELECT * FROM saml_connections WHERE id = @id AND project_id = @project_id;

-- name: GetSAMLConnectionAnyProject :one
-- Internal: the ACS and metadata URLs carry only the connection ID; the
-- connection then decides the project.
SELECT * FROM saml_connections WHERE id = @id;

-- name: ListSAMLConnections :many
SELECT * FROM saml_connections WHERE project_id = @project_id ORDER BY created_at;

-- name: DeleteSAMLConnection :execrows
DELETE FROM saml_connections WHERE id = @id AND project_id = @project_id;

-- name: ClearSAMLConnectionDomains :exec
-- A separate statement from AddSAMLConnectionDomains: in one statement the
-- unique check would still see the rows being deleted, so re-saving a
-- connection with its own domains would conflict with itself.
DELETE FROM saml_connection_domains WHERE project_id = @project_id AND connection_id = @connection_id;

-- name: AddSAMLConnectionDomains :exec
INSERT INTO saml_connection_domains (project_id, domain, connection_id)
SELECT @project_id, unnest(@domains::text[]), @connection_id;

-- name: ListSAMLConnectionDomains :many
SELECT domain, connection_id FROM saml_connection_domains WHERE project_id = @project_id ORDER BY domain;

-- name: GetSAMLConnectionByDomain :one
SELECT c.* FROM saml_connection_domains d JOIN saml_connections c ON c.id = d.connection_id
WHERE d.project_id = @project_id AND d.domain = @domain;

-- name: SetSCIMToken :exec
UPDATE saml_connections SET scim_token_hash = sqlc.narg('scim_token_hash'), updated_at = @now
WHERE id = @id AND project_id = @project_id;

-- name: GetSAMLConnectionBySCIMToken :one
SELECT * FROM saml_connections WHERE scim_token_hash = @scim_token_hash AND enabled;

-- name: ListUsersInDomains :many
-- SCIM: a connection's users, oldest first, optionally one address.
SELECT * FROM users
WHERE project_id = @project_id AND deleted_at IS NULL
  AND split_part(email::text, '@', 2) = ANY (@domains::text[])
  AND (sqlc.narg('email')::text IS NULL OR email = sqlc.narg('email'))
ORDER BY created_at, id
LIMIT @lim OFFSET @off;

-- name: CountUsersInDomains :one
SELECT count(*) FROM users
WHERE project_id = @project_id AND deleted_at IS NULL
  AND split_part(email::text, '@', 2) = ANY (@domains::text[])
  AND (sqlc.narg('email')::text IS NULL OR email = sqlc.narg('email'));

-- name: CreateAuditSink :one
INSERT INTO audit_sinks (id, project_id, name, kind, config, secret_encrypted, enabled, cursor_occurred_at, created_at, updated_at)
VALUES (@id, @project_id, @name, @kind, @config, @secret_encrypted, @enabled, sqlc.narg('cursor_occurred_at'), @now, @now)
RETURNING *;

-- name: ListAuditSinks :many
SELECT * FROM audit_sinks WHERE project_id = @project_id ORDER BY created_at;

-- name: GetAuditSink :one
SELECT * FROM audit_sinks WHERE id = @id AND project_id = @project_id;

-- name: SetAuditSinkEnabled :one
UPDATE audit_sinks SET enabled = @enabled, updated_at = @now WHERE id = @id AND project_id = @project_id
RETURNING *;

-- name: DeleteAuditSink :execrows
DELETE FROM audit_sinks WHERE id = @id AND project_id = @project_id;

-- name: LockDueAuditSinks :many
-- Export job: enabled sinks, each claimed by one worker at a time.
SELECT * FROM audit_sinks WHERE enabled ORDER BY id FOR UPDATE SKIP LOCKED;

-- name: AuditEventsForSink :many
-- The next batch after a sink's cursor. The default project's sinks also
-- carry instance-level events (no project), the deployment's own record.
SELECT * FROM audit_events
WHERE (project_id = @project_id OR (@include_instance::bool AND project_id IS NULL))
  AND occurred_at < @before
  AND (sqlc.narg('after_at')::timestamptz IS NULL OR (occurred_at, id) > (sqlc.narg('after_at'), sqlc.narg('after_id')::uuid))
ORDER BY occurred_at, id
LIMIT @lim;

-- name: AdvanceAuditSink :exec
UPDATE audit_sinks SET cursor_occurred_at = @cursor_occurred_at, cursor_id = @cursor_id,
    last_success_at = @now, last_error = NULL, updated_at = @now
WHERE id = @id;

-- name: FailAuditSink :exec
UPDATE audit_sinks SET last_error = @last_error, updated_at = @now WHERE id = @id;

-- name: SSOEnforcedForDomain :one
-- Whether an enabled connection that enforces SSO covers this email domain.
SELECT EXISTS (
    SELECT 1 FROM saml_connection_domains d
    JOIN saml_connections c ON c.project_id = d.project_id AND c.id = d.connection_id
    WHERE d.project_id = @project_id AND d.domain = @domain AND c.enabled AND c.enforce
) AS enforced;

-- name: SetProjectSettings :one
UPDATE projects SET settings = @settings, updated_at = @now WHERE id = @id RETURNING *;

-- name: SetProjectOwnIssuer :one
UPDATE projects SET own_issuer = @own_issuer, updated_at = @now WHERE id = @id RETURNING *;

-- name: SetProjectCustomDomain :one
UPDATE projects SET custom_domain = sqlc.narg('custom_domain'), updated_at = @now WHERE id = @id RETURNING *;

-- name: SetAppURLAndOrigins :exec
UPDATE apps SET app_url = @app_url, allowed_origins = @allowed_origins, updated_at = @now
WHERE id = @id AND project_id = @project_id;

-- name: SetAppAppearance :one
UPDATE apps SET appearance = @appearance, updated_at = @now WHERE id = @id AND project_id = @project_id RETURNING *;

-- name: SetOIDCClientOptions :one
UPDATE apps SET subject_type = @subject_type, post_logout_redirect_uris = @post_logout_redirect_uris,
    backchannel_logout_uri = sqlc.narg('backchannel_logout_uri'), updated_at = @now
WHERE id = @id AND project_id = @project_id AND type = 'oidc'
RETURNING *;

-- name: SetSAMLConnectionOptions :exec
UPDATE saml_connections SET idp_initiated_app_id = sqlc.narg('idp_initiated_app_id'),
    idp_initiated_redirect_uri = sqlc.narg('idp_initiated_redirect_uri'), sign_requests = @sign_requests,
    idp_slo_url = sqlc.narg('idp_slo_url')
WHERE id = @id AND project_id = @project_id;

-- name: SetSAMLSPKey :exec
UPDATE saml_connections SET sp_private_key_encrypted = @sp_private_key_encrypted, sp_certificate = @sp_certificate
WHERE id = @id AND project_id = @project_id;
