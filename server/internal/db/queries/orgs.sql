-- name: CreateOrganization :one
INSERT INTO organizations (id, name, slug, metadata, created_at, updated_at)
VALUES (@id, @name, @slug, @metadata, @now, @now)
RETURNING *;

-- name: GetOrganization :one
SELECT * FROM organizations WHERE id = @id;

-- name: ListOrganizations :many
SELECT * FROM organizations
WHERE (sqlc.narg('query')::text IS NULL OR slug LIKE sqlc.narg('query') || '%' OR lower(name) LIKE '%' || lower(sqlc.narg('query')) || '%')
ORDER BY created_at DESC
LIMIT @lim;

-- name: UpdateOrganization :one
UPDATE organizations SET
    name = COALESCE(sqlc.narg('name'), name),
    slug = COALESCE(sqlc.narg('slug'), slug),
    metadata = COALESCE(sqlc.narg('metadata')::jsonb, metadata),
    updated_at = @now
WHERE id = @id
RETURNING *;

-- name: DeleteOrganization :execrows
DELETE FROM organizations WHERE id = @id;

-- name: UpsertMembership :one
INSERT INTO memberships (org_id, user_id, role_id, created_at)
VALUES (@org_id, @user_id, @role_id, @now)
ON CONFLICT (org_id, user_id) DO UPDATE SET role_id = EXCLUDED.role_id
RETURNING *;

-- name: GetMembership :one
SELECT * FROM memberships WHERE org_id = @org_id AND user_id = @user_id;

-- name: DeleteMembership :execrows
DELETE FROM memberships WHERE org_id = @org_id AND user_id = @user_id;

-- name: ListOrgMembers :many
SELECT m.org_id, m.user_id, m.created_at, r.key AS role_key, u.email, u.display_name, u.status
FROM memberships m
JOIN roles r ON r.id = m.role_id
JOIN users u ON u.id = m.user_id
WHERE m.org_id = @org_id
ORDER BY m.created_at;

-- name: ListUserOrganizations :many
SELECT o.*, r.key AS role_key
FROM memberships m
JOIN organizations o ON o.id = m.org_id
JOIN roles r ON r.id = m.role_id
WHERE m.user_id = @user_id
ORDER BY o.name;

-- name: CreatePermission :exec
INSERT INTO permissions (key, description) VALUES (@key, @description)
ON CONFLICT (key) DO UPDATE SET description = EXCLUDED.description;

-- name: ListPermissions :many
SELECT * FROM permissions ORDER BY key;

-- name: DeletePermission :execrows
DELETE FROM permissions WHERE key = @key;

-- name: CreateRole :one
INSERT INTO roles (id, key, name, description, created_at, updated_at)
VALUES (@id, @key, @name, @description, @now, @now)
RETURNING *;

-- name: GetRole :one
SELECT * FROM roles WHERE id = @id;

-- name: GetRoleByKey :one
SELECT * FROM roles WHERE key = @key;

-- name: ListRoles :many
SELECT * FROM roles ORDER BY key;

-- name: UpdateRole :one
UPDATE roles SET
    name = COALESCE(sqlc.narg('name'), name),
    description = COALESCE(sqlc.narg('description'), description),
    updated_at = @now
WHERE id = @id
RETURNING *;

-- name: DeleteRole :execrows
DELETE FROM roles WHERE id = @id;

-- name: SetRolePermissions :exec
WITH cleared AS (DELETE FROM role_permissions WHERE role_id = @role_id)
INSERT INTO role_permissions (role_id, permission)
SELECT @role_id, unnest(@permissions::text[])
ON CONFLICT DO NOTHING;

-- name: ListRolePermissions :many
SELECT role_id, permission FROM role_permissions ORDER BY permission;

-- name: GrantUserRole :exec
INSERT INTO user_roles (user_id, role_id, created_at) VALUES (@user_id, @role_id, @now)
ON CONFLICT DO NOTHING;

-- name: RevokeUserRole :execrows
DELETE FROM user_roles WHERE user_id = @user_id AND role_id = @role_id;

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
INSERT INTO org_invitations (id, org_id, email, role_id, token_hash, invited_by, expires_at, created_at)
VALUES (@id, @org_id, @email, @role_id, @token_hash, @invited_by, @expires_at, @now)
RETURNING *;

-- name: GetInvitationByHashForUpdate :one
SELECT * FROM org_invitations WHERE token_hash = @token_hash FOR UPDATE;

-- name: ListOrgInvitations :many
SELECT i.*, r.key AS role_key FROM org_invitations i JOIN roles r ON r.id = i.role_id
WHERE i.org_id = @org_id AND i.accepted_at IS NULL AND i.expires_at > @now
ORDER BY i.created_at DESC;

-- name: AcceptInvitation :exec
UPDATE org_invitations SET accepted_at = @now WHERE id = @id;

-- name: DeleteInvitation :execrows
DELETE FROM org_invitations WHERE id = @id AND org_id = @org_id;
