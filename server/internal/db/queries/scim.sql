-- name: CreateSCIMGroup :one
INSERT INTO scim_groups (id, project_id, connection_id, display_name, external_id, created_at, updated_at)
VALUES (@id, @project_id, @connection_id, @display_name, sqlc.narg('external_id'), @now, @now)
RETURNING *;

-- name: GetSCIMGroup :one
SELECT * FROM scim_groups WHERE id = @id AND project_id = @project_id AND connection_id = @connection_id;

-- name: ListSCIMGroups :many
SELECT * FROM scim_groups
WHERE project_id = @project_id AND connection_id = @connection_id
  AND (sqlc.narg('display_name')::text IS NULL OR display_name = sqlc.narg('display_name'))
  AND (sqlc.narg('external_id')::text IS NULL OR external_id = sqlc.narg('external_id'))
ORDER BY created_at, id
LIMIT @lim OFFSET @off;

-- name: CountSCIMGroups :one
SELECT count(*) FROM scim_groups
WHERE project_id = @project_id AND connection_id = @connection_id
  AND (sqlc.narg('display_name')::text IS NULL OR display_name = sqlc.narg('display_name'))
  AND (sqlc.narg('external_id')::text IS NULL OR external_id = sqlc.narg('external_id'));

-- name: UpdateSCIMGroup :one
UPDATE scim_groups SET display_name = @display_name, external_id = sqlc.narg('external_id'), updated_at = @now
WHERE id = @id AND project_id = @project_id AND connection_id = @connection_id
RETURNING *;

-- name: TouchSCIMGroup :exec
UPDATE scim_groups SET updated_at = @now WHERE id = @id AND project_id = @project_id;

-- name: DeleteSCIMGroup :execrows
DELETE FROM scim_groups WHERE id = @id AND project_id = @project_id AND connection_id = @connection_id;

-- name: ListSCIMGroupMembers :many
SELECT u.id, u.email FROM scim_group_members m JOIN users u ON u.id = m.user_id
WHERE m.project_id = @project_id AND m.group_id = @group_id
ORDER BY u.email;

-- name: AddSCIMGroupMember :exec
INSERT INTO scim_group_members (project_id, group_id, user_id) VALUES (@project_id, @group_id, @user_id)
ON CONFLICT DO NOTHING;

-- name: RemoveSCIMGroupMember :exec
DELETE FROM scim_group_members WHERE project_id = @project_id AND group_id = @group_id AND user_id = @user_id;

-- name: ClearSCIMGroupMembers :many
DELETE FROM scim_group_members WHERE project_id = @project_id AND group_id = @group_id
RETURNING user_id;

-- name: UserSCIMGroupNames :many
SELECT g.display_name FROM scim_group_members m JOIN scim_groups g ON g.id = m.group_id
WHERE m.project_id = @project_id AND m.user_id = @user_id AND g.connection_id = @connection_id;

-- name: ConnectionHasSCIMGroups :one
SELECT EXISTS (SELECT 1 FROM scim_groups WHERE project_id = @project_id AND connection_id = @connection_id) AS has_groups;
