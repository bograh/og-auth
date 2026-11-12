-- name: CreateUser :one
INSERT INTO users (id, project_id, email, email_verified_at, phone, display_name, avatar_url, locale, status,
                   public_metadata, private_metadata, server_metadata, created_at, updated_at)
VALUES (@id, @project_id, @email, @email_verified_at, @phone, @display_name, @avatar_url, @locale, @status,
        @public_metadata, @private_metadata, @server_metadata, @now, @now)
RETURNING *;

-- name: GetUser :one
SELECT * FROM users WHERE id = @id AND project_id = @project_id;

-- name: GetUserForUpdate :one
SELECT * FROM users WHERE id = @id AND project_id = @project_id FOR UPDATE;

-- name: GetLiveUserByEmail :one
SELECT * FROM users WHERE project_id = @project_id AND email = @email AND deleted_at IS NULL;

-- name: UpdateUser :one
UPDATE users SET
    email             = CASE WHEN @set_email::bool THEN @email ELSE email END,
    email_verified_at = CASE WHEN @set_email_verified_at::bool THEN sqlc.narg('email_verified_at') ELSE email_verified_at END,
    phone             = CASE WHEN @set_phone::bool THEN sqlc.narg('phone') ELSE phone END,
    -- A new number is not verified, whoever sets it.
    phone_verified_at = CASE WHEN @set_phone::bool AND sqlc.narg('phone') IS DISTINCT FROM phone THEN NULL ELSE phone_verified_at END,
    display_name      = CASE WHEN @set_display_name::bool THEN sqlc.narg('display_name') ELSE display_name END,
    avatar_url        = CASE WHEN @set_avatar_url::bool THEN sqlc.narg('avatar_url') ELSE avatar_url END,
    locale            = CASE WHEN @set_locale::bool THEN sqlc.narg('locale') ELSE locale END,
    status            = CASE WHEN @set_status::bool THEN @status ELSE status END,
    public_metadata   = CASE WHEN @set_public_metadata::bool THEN @public_metadata ELSE public_metadata END,
    private_metadata  = CASE WHEN @set_private_metadata::bool THEN @private_metadata ELSE private_metadata END,
    server_metadata   = CASE WHEN @set_server_metadata::bool THEN @server_metadata ELSE server_metadata END,
    updated_at        = @now
WHERE id = @id AND project_id = @project_id AND deleted_at IS NULL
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
WHERE id = @id AND project_id = @project_id AND deleted_at IS NULL;

-- name: HardDeleteUser :execrows
DELETE FROM users WHERE id = @id AND project_id = @project_id;

-- name: SetUserTokensValidAfter :exec
UPDATE users SET tokens_valid_after = @tokens_valid_after WHERE id = @id;

-- name: SetUserAdminRole :exec
UPDATE users SET admin_role = sqlc.narg('admin_role'), updated_at = @now WHERE id = @id;

-- name: ListUsers :many
-- Keyset pagination, newest first. Deleted users appear only when asked for.
SELECT u.* FROM users u
WHERE u.project_id = @project_id
  AND (CASE WHEN sqlc.narg('status')::text IS NULL THEN u.deleted_at IS NULL ELSE u.status = sqlc.narg('status') END)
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
SELECT id, project_id, tokens_valid_after FROM users
WHERE (sqlc.narg('project_id')::uuid IS NULL OR project_id = sqlc.narg('project_id'))
  AND tokens_valid_after IS NOT NULL AND tokens_valid_after >= @since
ORDER BY tokens_valid_after;

-- name: CreateIdentity :one
INSERT INTO identities (id, project_id, user_id, provider, provider_subject, provider_email, raw_profile, created_at, updated_at)
VALUES (@id, @project_id, @user_id, @provider, @provider_subject, @provider_email, @raw_profile, @now, @now)
RETURNING *;

-- name: GetIdentityByProviderSubject :one
SELECT * FROM identities WHERE project_id = @project_id AND provider = @provider AND provider_subject = @provider_subject;

-- name: ListIdentitiesByUser :many
SELECT * FROM identities WHERE user_id = @user_id ORDER BY created_at;

-- name: UpsertPasswordCredential :exec
INSERT INTO password_credentials (user_id, hash, algorithm, params, created_at, updated_at)
VALUES (@user_id, @hash, @algorithm, @params, @now, @now)
ON CONFLICT (user_id) DO UPDATE
SET hash = EXCLUDED.hash, algorithm = EXCLUDED.algorithm, params = EXCLUDED.params, updated_at = EXCLUDED.updated_at;

-- name: GetPasswordCredential :one
SELECT * FROM password_credentials WHERE user_id = @user_id;

-- name: EraseUser :execrows
-- Hard delete, step one: strip everything personal straight away. The row
-- itself stays (already revoked, marked for erasure) until its access tokens
-- have expired, so the revocation snapshot can still be built from it.
UPDATE users SET
    email = 'erased+' || id::text || '@invalid.invalid', email_verified_at = NULL,
    phone = NULL, display_name = NULL, avatar_url = NULL, locale = NULL,
    public_metadata = '{}', private_metadata = '{}', server_metadata = '{"og_erase": true}',
    admin_role = NULL, status = 'deleted', deleted_at = COALESCE(deleted_at, @now), updated_at = @now
WHERE id = @id;

-- name: DeleteUserCredentials :exec
WITH a AS (DELETE FROM identities WHERE identities.user_id = @user_id),
     b AS (DELETE FROM password_credentials WHERE password_credentials.user_id = @user_id),
     c AS (DELETE FROM mfa_factors WHERE mfa_factors.user_id = @user_id)
DELETE FROM verification_tokens WHERE verification_tokens.user_id = @user_id;

-- name: DeleteErasedUsers :execrows
-- Hard delete, step two (maintenance job).
DELETE FROM users WHERE deleted_at < @before AND server_metadata @> '{"og_erase": true}';

-- name: DeletePasswordCredential :exec
DELETE FROM password_credentials WHERE user_id = @user_id;

-- name: DeleteIdentity :execrows
DELETE FROM identities WHERE id = @id AND user_id = @user_id;

-- name: DeleteIdentityByProvider :exec
DELETE FROM identities WHERE user_id = @user_id AND provider = @provider;

-- name: ImportPasswordCredential :exec
INSERT INTO password_credentials (user_id, hash, algorithm, params, created_at, updated_at)
VALUES (@user_id, @hash, @algorithm, '{}', @now, @now);

-- name: ListAuditEventsForUser :many
SELECT * FROM audit_events
WHERE project_id = @project_id::uuid AND (actor_id = @user_id::text OR target_id = @user_id::text)
ORDER BY occurred_at DESC
LIMIT 1000;

-- name: ListAllUsersPage :many
-- Export: every user including deleted ones, in creation order.
SELECT * FROM users
WHERE project_id = @project_id
  AND (sqlc.narg('after_created_at')::timestamptz IS NULL
       OR (created_at, id) > (sqlc.narg('after_created_at'), sqlc.narg('after_id')::uuid))
ORDER BY created_at, id
LIMIT @lim;


-- name: GetUserByVerifiedPhone :one
SELECT * FROM users
WHERE project_id = @project_id AND phone = @phone AND phone_verified_at IS NOT NULL AND deleted_at IS NULL;

-- name: SetUserVerifiedPhone :one
UPDATE users SET phone = @phone, phone_verified_at = @now, updated_at = @now
WHERE id = @id AND project_id = @project_id AND deleted_at IS NULL
RETURNING *;

-- name: AnalyticsDaily :many
-- DASH-10: sign-ups, successful and failed sign-ins per day in a time zone,
-- optionally for one app (sign-ups by admins, SCIM and imports have none).
WITH days AS (
    SELECT generate_series(@first_day::date, @last_day::date, interval '1 day')::date AS day
), ev AS (
    SELECT (e.at AT TIME ZONE @tz::text)::date AS day, e.kind FROM analytics_events e
    WHERE e.project_id = @project_id AND e.at >= @since AND e.at <= @until
      AND (sqlc.narg('app_id')::uuid IS NULL OR e.app_id = sqlc.narg('app_id'))
)
SELECT d.day::date AS day,
    count(e.kind) FILTER (WHERE e.kind = 'sign_up') AS sign_ups,
    count(e.kind) FILTER (WHERE e.kind = 'sign_in') AS sign_ins,
    count(e.kind) FILTER (WHERE e.kind = 'sign_in_failed') AS failed_sign_ins
FROM days d LEFT JOIN ev e ON e.day = d.day
GROUP BY d.day
ORDER BY d.day;

-- name: AnalyticsRetention :many
-- Weekly cohorts by sign-up week (in a time zone): for each, how many of its
-- users were active in each week after.
WITH cohort AS (
    SELECT u.id, date_trunc('week', u.created_at AT TIME ZONE @tz::text)::date AS week
    FROM users u
    WHERE u.project_id = @project_id AND u.deleted_at IS NULL AND u.created_at >= @since
)
SELECT c.week::date AS week, o.n::integer AS week_offset,
    count(DISTINCT c.id) AS users, count(DISTINCT a.user_id) AS active
FROM cohort c
CROSS JOIN generate_series(0, @last_offset::integer) AS o (n)
LEFT JOIN user_active_days a ON a.user_id = c.id
    AND a.day >= c.week + 7 * o.n AND a.day < c.week + 7 * (o.n + 1)
GROUP BY c.week, o.n
ORDER BY c.week, o.n;

-- name: CheckTimeZone :one
-- Fails for a zone Postgres doesn't know.
SELECT (now() AT TIME ZONE @name::text)::timestamp AS local_now;

-- name: InsertAnalyticsEvent :exec
INSERT INTO analytics_events (project_id, app_id, kind, at) VALUES (@project_id, @app_id, @kind, @at);

-- name: MarkUserActive :exec
INSERT INTO user_active_days (project_id, user_id, day) VALUES (@project_id, @user_id, @day)
ON CONFLICT DO NOTHING;

-- name: DeleteOldAnalytics :exec
WITH a AS (DELETE FROM analytics_events WHERE at < @before)
DELETE FROM user_active_days WHERE day < @before::date;

-- name: CountLiveUsers :one
SELECT count(*) FROM users WHERE project_id = @project_id AND deleted_at IS NULL;

-- name: CountMFAUsers :one
SELECT count(*) FROM users u
WHERE u.project_id = @project_id AND u.deleted_at IS NULL
  AND EXISTS (SELECT 1 FROM mfa_factors f WHERE f.user_id = u.id AND f.verified_at IS NOT NULL AND f.type IN ('totp', 'webauthn'));

-- name: CountActiveSessions :one
SELECT count(*) FROM sessions
WHERE project_id = @project_id AND revoked_at IS NULL AND expires_at > @now AND idle_expires_at > @now;

-- name: CountActiveUsersSince :one
SELECT count(DISTINCT user_id) FROM sessions WHERE project_id = @project_id AND last_active_at >= @since;

-- name: ListOperatorProjects :many
SELECT project_id FROM operator_projects WHERE user_id = @user_id ORDER BY project_id;

-- name: ListAllOperatorProjects :many
SELECT user_id, project_id FROM operator_projects ORDER BY user_id, project_id;

-- name: ClearOperatorProjects :exec
DELETE FROM operator_projects WHERE user_id = @user_id;

-- name: AddOperatorProjects :exec
INSERT INTO operator_projects (user_id, project_id) SELECT @user_id, unnest(@projects::uuid[]);

-- name: SetOperatorRestricted :exec
UPDATE users SET operator_restricted = @restricted, updated_at = @now WHERE id = @id AND project_id = '00000000-0000-0000-0000-000000000001';
