-- name: CreateOrganization :one
INSERT INTO organizations (id, project_id, name, slug, metadata, requires_mfa, created_at, updated_at)
VALUES (@id, @project_id, @name, @slug, @metadata, @requires_mfa, @now, @now)
RETURNING *;

-- name: GetOrganization :one
SELECT * FROM organizations WHERE id = @id AND project_id = @project_id;

-- name: LockSlug :exec
-- Serializes slug generation for one base name until the transaction ends,
-- so concurrent creates number their slugs instead of colliding.
SELECT pg_advisory_xact_lock(hashtextextended(@scope::text || ':' || @base::text, 0));

-- name: OrgSlugsLike :many
-- Slugs equal to @base or numbered from it (base-2, base-3, ...), so a
-- generated slug can pick the first free one.
SELECT slug FROM organizations
WHERE project_id = @project_id AND (slug = @base::text OR slug LIKE @base::text || '-%');

-- name: ListOrganizations :many
SELECT * FROM organizations
WHERE project_id = @project_id
  AND (sqlc.narg('query')::text IS NULL OR slug LIKE sqlc.narg('query') || '%' OR lower(name) LIKE '%' || lower(sqlc.narg('query')) || '%')
ORDER BY created_at DESC
LIMIT @lim;

-- name: UpdateOrganization :one
UPDATE organizations SET
    name = COALESCE(sqlc.narg('name'), name),
    slug = COALESCE(sqlc.narg('slug'), slug),
    metadata = COALESCE(sqlc.narg('metadata')::jsonb, metadata),
    requires_mfa = COALESCE(sqlc.narg('requires_mfa'), requires_mfa),
    updated_at = @now
WHERE id = @id AND project_id = @project_id
RETURNING *;

-- name: DeleteOrganization :execrows
DELETE FROM organizations WHERE id = @id AND project_id = @project_id;

-- name: UpsertMembership :one
INSERT INTO memberships (project_id, org_id, user_id, role_id, created_at)
VALUES (@project_id, @org_id, @user_id, @role_id, @now)
ON CONFLICT (org_id, user_id) DO UPDATE SET role_id = EXCLUDED.role_id
RETURNING *;

-- name: GetMembership :one
SELECT * FROM memberships WHERE project_id = @project_id AND org_id = @org_id AND user_id = @user_id;

-- name: DeleteMembership :execrows
DELETE FROM memberships WHERE project_id = @project_id AND org_id = @org_id AND user_id = @user_id;

-- name: ListOrgMembers :many
SELECT m.org_id, m.user_id, m.created_at, r.key AS role_key, u.email, u.display_name, u.status
FROM memberships m
JOIN roles r ON r.id = m.role_id
JOIN users u ON u.id = m.user_id
WHERE m.project_id = @project_id AND m.org_id = @org_id
ORDER BY m.created_at;

-- name: ListUserOrganizations :many
SELECT o.*, r.key AS role_key
FROM memberships m
JOIN organizations o ON o.id = m.org_id
JOIN roles r ON r.id = m.role_id
WHERE m.user_id = @user_id
ORDER BY o.name;

-- name: CreatePermission :exec
INSERT INTO permissions (project_id, key, description) VALUES (@project_id, @key, @description)
ON CONFLICT (project_id, key) DO UPDATE SET description = EXCLUDED.description;

-- name: ListPermissions :many
SELECT * FROM permissions WHERE project_id = @project_id ORDER BY key;

-- name: DeletePermission :execrows
DELETE FROM permissions WHERE project_id = @project_id AND key = @key;

-- name: CreateRole :one
INSERT INTO roles (id, project_id, key, name, description, requires_mfa, created_at, updated_at)
VALUES (@id, @project_id, @key, @name, @description, @requires_mfa, @now, @now)
RETURNING *;

-- name: GetRole :one
SELECT * FROM roles WHERE id = @id AND project_id = @project_id;

-- name: GetRoleByKey :one
SELECT * FROM roles WHERE project_id = @project_id AND key = @key;

-- name: ListRoles :many
SELECT * FROM roles WHERE project_id = @project_id ORDER BY key;

-- name: UpdateRole :one
UPDATE roles SET
    name = COALESCE(sqlc.narg('name'), name),
    description = COALESCE(sqlc.narg('description'), description),
    requires_mfa = COALESCE(sqlc.narg('requires_mfa'), requires_mfa),
    updated_at = @now
WHERE id = @id AND project_id = @project_id
RETURNING *;

-- name: DeleteRole :execrows
DELETE FROM roles WHERE id = @id AND project_id = @project_id;

-- name: SetRolePermissions :exec
WITH cleared AS (DELETE FROM role_permissions WHERE role_id = @role_id)
INSERT INTO role_permissions (project_id, role_id, permission)
SELECT @project_id, @role_id, unnest(@permissions::text[])
ON CONFLICT DO NOTHING;

-- name: ListRolePermissions :many
SELECT role_id, permission FROM role_permissions WHERE project_id = @project_id ORDER BY permission;

-- name: GrantUserRole :exec
INSERT INTO user_roles (project_id, user_id, role_id, created_at) VALUES (@project_id, @user_id, @role_id, @now)
ON CONFLICT DO NOTHING;

-- name: RevokeUserRole :execrows
DELETE FROM user_roles WHERE project_id = @project_id AND user_id = @user_id AND role_id = @role_id;

-- name: ListUserGlobalRoles :many
SELECT r.* FROM user_roles ur JOIN roles r ON r.id = ur.role_id WHERE ur.user_id = @user_id ORDER BY r.key;

-- name: TokenAuthorization :many
-- Role keys and permissions for a token: global roles plus the role in the
-- session's organization. One row per (role, permission); permission may be NULL.
SELECT r.key AS role_key, rp.permission
FROM roles r
LEFT JOIN role_permissions rp ON rp.role_id = r.id
WHERE r.id IN (
    SELECT ur.role_id FROM user_roles ur WHERE ur.user_id = @user_id
    UNION
    SELECT m.role_id FROM memberships m WHERE m.user_id = @user_id AND m.org_id = sqlc.narg('org_id')
);

-- name: CreateInvitation :one
INSERT INTO org_invitations (id, project_id, org_id, email, role_id, token_hash, invited_by, expires_at, created_at)
VALUES (@id, @project_id, @org_id, @email, @role_id, @token_hash, @invited_by, @expires_at, @now)
RETURNING *;

-- name: GetInvitationByHashForUpdate :one
SELECT * FROM org_invitations WHERE token_hash = @token_hash FOR UPDATE;

-- name: ListOrgInvitations :many
SELECT i.*, r.key AS role_key FROM org_invitations i JOIN roles r ON r.id = i.role_id
WHERE i.project_id = @project_id AND i.org_id = @org_id AND i.accepted_at IS NULL AND i.expires_at > @now
ORDER BY i.created_at DESC;

-- name: AcceptInvitation :exec
UPDATE org_invitations SET accepted_at = @now WHERE id = @id;

-- name: DeleteInvitation :execrows
DELETE FROM org_invitations WHERE id = @id AND org_id = @org_id AND project_id = @project_id;

-- name: UserRequiresMFA :one
-- AUTH-11: a global role, an organization, or a role held in an
-- organization requires two-step verification for this user.
SELECT EXISTS (
    SELECT 1 FROM user_roles ur JOIN roles r ON r.id = ur.role_id
    WHERE ur.project_id = @project_id AND ur.user_id = @user_id AND r.requires_mfa
) OR EXISTS (
    SELECT 1 FROM memberships m
    JOIN organizations o ON o.id = m.org_id
    JOIN roles r ON r.id = m.role_id
    WHERE m.project_id = @project_id AND m.user_id = @user_id AND (o.requires_mfa OR r.requires_mfa)
) AS required;

-- name: RevokeSessionsNeedingMFA :many
-- AUTH-11, applied at once: live sessions that aren't two-step verified,
-- of users whom a policy now requires to be (the session's app, a global
-- role, an organization or a role in one). Support sessions are left
-- alone. user_id narrows it to one user.
UPDATE sessions s SET revoked_at = @now, revoked_reason = 'policy'
WHERE s.project_id = @project_id AND s.revoked_at IS NULL AND s.impersonator_id IS NULL
  AND NOT ('mfa' = ANY (s.amr))
  AND (sqlc.narg('user_id')::uuid IS NULL OR s.user_id = sqlc.narg('user_id'))
  AND (
    EXISTS (SELECT 1 FROM apps a WHERE a.id = s.app_id AND a.mfa_policy = 'required')
    OR EXISTS (SELECT 1 FROM user_roles ur JOIN roles r ON r.id = ur.role_id
               WHERE ur.project_id = s.project_id AND ur.user_id = s.user_id AND r.requires_mfa)
    OR EXISTS (SELECT 1 FROM memberships m JOIN organizations o ON o.id = m.org_id JOIN roles r ON r.id = m.role_id
               WHERE m.project_id = s.project_id AND m.user_id = s.user_id AND (o.requires_mfa OR r.requires_mfa))
  )
RETURNING s.id, s.user_id;
