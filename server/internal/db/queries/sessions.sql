-- name: CreateSession :one
INSERT INTO sessions (id, project_id, user_id, app_id, org_id, amr, ip, user_agent, device_label, geo,
                      created_at, last_active_at, auth_time, expires_at, idle_expires_at, impersonator_id, scopes)
VALUES (@id, @project_id, @user_id, @app_id, sqlc.narg('org_id'), @amr, @ip, @user_agent, @device_label, @geo,
        @now, @now, COALESCE(sqlc.narg('auth_time')::timestamptz, @now), @expires_at, @idle_expires_at, sqlc.narg('impersonator_id'),
        sqlc.narg('scopes')::text[])
RETURNING *;

-- name: GetSession :one
-- Internal: the ID comes from a verified token or refresh token. Admin
-- paths use GetProjectSession.
SELECT * FROM sessions WHERE id = @id;

-- name: GetProjectSession :one
SELECT * FROM sessions WHERE id = @id AND project_id = @project_id;

-- name: GetSessionForUpdate :one
SELECT * FROM sessions WHERE id = @id FOR UPDATE;

-- name: ListActiveSessionsByUser :many
SELECT * FROM sessions
WHERE user_id = @user_id AND revoked_at IS NULL AND expires_at > @now AND idle_expires_at > @now
ORDER BY last_active_at DESC;

-- name: ListSessionsByUser :many
SELECT * FROM sessions WHERE user_id = @user_id ORDER BY created_at DESC LIMIT 500;

-- name: RevokeSession :one
UPDATE sessions SET revoked_at = @now, revoked_reason = @reason
WHERE id = @id AND project_id = @project_id AND revoked_at IS NULL
RETURNING *;

-- name: RevokeUserSessions :many
UPDATE sessions SET revoked_at = @now, revoked_reason = @reason
WHERE user_id = @user_id AND revoked_at IS NULL
  AND (sqlc.narg('except_id')::uuid IS NULL OR id <> sqlc.narg('except_id'))
RETURNING id;

-- name: RevokeAppSessions :many
UPDATE sessions SET revoked_at = @now, revoked_reason = @reason
WHERE project_id = @project_id AND app_id = @app_id AND revoked_at IS NULL
RETURNING id;

-- name: TouchSession :exec
UPDATE sessions SET last_active_at = @now, idle_expires_at = @idle_expires_at, ip = @ip, geo = @geo
WHERE id = @id;

-- name: SetSessionAmr :exec
UPDATE sessions SET amr = @amr WHERE id = @id;

-- name: StepUpSession :one
-- Re-authentication (AUTH-12): records fresh proof and the methods used.
UPDATE sessions SET auth_time = @auth_time, amr = @amr WHERE id = @id
RETURNING *;

-- name: SetSessionOrg :one
UPDATE sessions SET org_id = sqlc.narg('org_id') WHERE id = @id
RETURNING *;

-- name: RevokeOrgSessions :many
UPDATE sessions SET revoked_at = @now, revoked_reason = @reason
WHERE project_id = @project_id AND org_id = @org_id AND revoked_at IS NULL
  AND (sqlc.narg('user_id')::uuid IS NULL OR user_id = sqlc.narg('user_id'))
RETURNING id;

-- name: RevokeAllSessions :many
-- Emergency kill switch (REV-4), for one project or (project_id NULL) for
-- the whole instance.
UPDATE sessions SET revoked_at = @now, revoked_reason = @reason
WHERE revoked_at IS NULL
  AND (sqlc.narg('project_id')::uuid IS NULL OR project_id = sqlc.narg('project_id'))
RETURNING id, project_id;

-- name: CountRecentDeviceSessions :one
-- Has this user signed in from this device and network before? (NTF-3)
SELECT count(*) FROM sessions
WHERE user_id = @user_id AND id <> @exclude_id
  AND device_label IS NOT DISTINCT FROM sqlc.narg('device_label')
  AND ip IS NOT NULL AND ip << @network::cidr;

-- name: InsertRevocationEpoch :exec
INSERT INTO revocation_epochs (project_id, valid_after, reason, created_at)
VALUES (sqlc.narg('project_id'), @valid_after, @reason, @now);

-- name: LatestRevocationEpoch :one
-- The instant before which no token of this project is valid: its own kill
-- switch or the instance-wide one, whichever is later.
SELECT COALESCE(max(valid_after), 'epoch'::timestamptz)::timestamptz AS valid_after
FROM revocation_epochs WHERE project_id = @project_id::uuid OR project_id IS NULL;

-- name: CountUserSessions :one
SELECT count(*) FROM sessions WHERE user_id = @user_id;

-- name: ListOperators :many
-- Operators are users of the default project (see projects migration).
SELECT * FROM users
WHERE project_id = '00000000-0000-0000-0000-000000000001' AND admin_role IS NOT NULL AND deleted_at IS NULL
ORDER BY created_at;

-- name: CountOwners :one
SELECT count(*) FROM users
WHERE project_id = '00000000-0000-0000-0000-000000000001' AND admin_role = 'owner' AND deleted_at IS NULL;

-- name: ListSessionRevocationsSince :many
-- One project, or every project when project_id is NULL (the hub's poll).
SELECT id, project_id, revoked_at, revoked_reason FROM sessions
WHERE (sqlc.narg('project_id')::uuid IS NULL OR project_id = sqlc.narg('project_id'))
  AND revoked_at IS NOT NULL AND revoked_at >= @since
ORDER BY revoked_at;

-- name: DeleteExpiredSessions :execrows
DELETE FROM sessions WHERE expires_at < @before OR (revoked_at IS NOT NULL AND revoked_at < @before);

-- name: CreateRefreshToken :exec
INSERT INTO refresh_tokens (id, session_id, family_id, token_hash, parent_id, expires_at, created_at)
VALUES (@id, @session_id, @family_id, @token_hash, @parent_id, @expires_at, @now);

-- name: GetRefreshTokenForUpdate :one
SELECT * FROM refresh_tokens WHERE id = @id FOR UPDATE;

-- name: CreateVerificationToken :exec
INSERT INTO verification_tokens (id, project_id, user_id, purpose, token_hash, email, expires_at, created_at)
VALUES (@id, @project_id, @user_id, @purpose, @token_hash, @email, @expires_at, @now);

-- name: GetVerificationTokenForUpdate :one
SELECT * FROM verification_tokens WHERE token_hash = @token_hash FOR UPDATE;

-- name: ConsumeVerificationToken :exec
UPDATE verification_tokens SET consumed_at = @now WHERE id = @id;

-- name: ConsumeUserVerificationTokens :exec
-- Invalidates every outstanding token of a purpose, e.g. older reset links.
UPDATE verification_tokens SET consumed_at = @now
WHERE user_id = @user_id AND purpose = @purpose AND consumed_at IS NULL;

-- name: DeleteExpiredVerificationTokens :execrows
DELETE FROM verification_tokens WHERE expires_at < @before;

-- name: GetRefreshToken :one
SELECT * FROM refresh_tokens WHERE id = @id;

-- name: ListRevocationEpochsSince :many
SELECT project_id, valid_after FROM revocation_epochs WHERE valid_after >= @since ORDER BY id;

-- name: ListLiveSessionsForLimit :many
-- Sessions that count towards an app's limit, oldest first, locked so
-- concurrent sign-ins cannot both slip under it.
SELECT id FROM sessions
WHERE user_id = @user_id AND app_id = @app_id AND revoked_at IS NULL
  AND expires_at > @now AND idle_expires_at > @now AND impersonator_id IS NULL
ORDER BY created_at, id
FOR UPDATE;

-- name: ForgetSessionIPs :execrows
-- §9.5.2: IP addresses and locations are kept only for geo.ip_retention
-- after a session was last used.
UPDATE sessions SET ip = NULL, geo = NULL
WHERE last_active_at < @before AND (ip IS NOT NULL OR geo IS NOT NULL);

-- name: ListPendingBackchannelLogouts :many
-- Revoked relying-party sessions whose app wants back-channel logout and
-- hasn't been told yet. Recent revocations only: older ones are moot.
SELECT s.id, s.user_id, s.project_id, s.app_id, s.logout_attempts, a.backchannel_logout_uri, a.subject_type
FROM sessions s JOIN apps a ON a.id = s.app_id
WHERE s.scopes IS NOT NULL AND s.revoked_at IS NOT NULL AND s.logout_notified_at IS NULL
  AND s.revoked_at > @since AND a.backchannel_logout_uri IS NOT NULL
ORDER BY s.revoked_at
LIMIT @lim;

-- name: MarkBackchannelLogout :exec
UPDATE sessions SET logout_attempts = logout_attempts + 1,
    logout_notified_at = CASE WHEN @done::bool THEN @now::timestamptz ELSE NULL END
WHERE id = @id;

-- name: RevokeUserFederatedSessions :many
-- Single logout from an IdP: the user's sessions that began with a
-- federated sign-in (SSO or social), not their password sessions.
UPDATE sessions SET revoked_at = @now, revoked_reason = @reason
WHERE user_id = @user_id AND project_id = @project_id AND revoked_at IS NULL AND amr[1] = 'fed'
RETURNING id;

-- name: ListLiveProjectSessionsForLimit :many
-- Sessions that count towards a project's per-user limit (all its apps),
-- oldest first, locked like ListLiveSessionsForLimit.
SELECT id FROM sessions
WHERE user_id = @user_id AND project_id = @project_id AND revoked_at IS NULL
  AND expires_at > @now AND idle_expires_at > @now AND impersonator_id IS NULL
ORDER BY created_at, id
FOR UPDATE;

-- name: GetRefreshBundle :one
-- Everything a refresh reads, in one round trip (GAP-018): the token and its
-- session, both locked as before, the user, and whether a role or an
-- organization requires two-step verification (AUTH-11, as UserRequiresMFA).
SELECT sqlc.embed(rt), sqlc.embed(s), sqlc.embed(u),
    (EXISTS (
        SELECT 1 FROM user_roles ur JOIN roles r ON r.id = ur.role_id
        WHERE ur.project_id = s.project_id AND ur.user_id = s.user_id AND r.requires_mfa
    ) OR EXISTS (
        SELECT 1 FROM memberships m
        JOIN organizations o ON o.id = m.org_id
        JOIN roles r ON r.id = m.role_id
        WHERE m.project_id = s.project_id AND m.user_id = s.user_id AND (o.requires_mfa OR r.requires_mfa)
    ))::boolean AS requires_mfa
FROM refresh_tokens rt
JOIN sessions s ON s.id = rt.session_id
JOIN users u ON u.id = s.user_id AND u.project_id = s.project_id
WHERE rt.id = @id
FOR UPDATE OF rt, s;

-- name: RotateRefreshToken :exec
-- Marks the presented token rotated and stores its successor, in one
-- round trip.
WITH rotated AS (
    UPDATE refresh_tokens SET rotated_at = @now WHERE refresh_tokens.id = @parent_id
)
INSERT INTO refresh_tokens (id, session_id, family_id, token_hash, parent_id, expires_at, created_at)
VALUES (@id, @session_id, @family_id, @token_hash, @parent_id, @expires_at, @now);
