-- name: CreateWorkspace :one
INSERT INTO workspaces (id, slug, name, plan, created_by, created_at, updated_at)
VALUES (@id, @slug, @name, 'free', @created_by, @now, @now)
RETURNING *;

-- name: WorkspaceSlugsLike :many
SELECT slug FROM workspaces WHERE slug = @base::text OR slug LIKE @base::text || '-%';

-- name: GetWorkspace :one
SELECT * FROM workspaces WHERE id = @id;

-- name: LockWorkspace :one
-- Serializes changes that are checked against the plan (projects, seats).
SELECT * FROM workspaces WHERE id = @id FOR UPDATE;

-- name: ListWorkspaces :many
SELECT w.*,
       (SELECT count(*) FROM workspace_members m WHERE m.workspace_id = w.id)::int AS members,
       (SELECT count(*) FROM projects p WHERE p.workspace_id = w.id AND p.environment = 'production')::int AS projects
FROM workspaces w
ORDER BY w.created_at DESC, w.id DESC
LIMIT 500;

-- name: SetWorkspacePlan :one
UPDATE workspaces SET plan = @plan, updated_at = @now WHERE id = @id RETURNING *;

-- name: RenameWorkspace :one
UPDATE workspaces SET name = @name, updated_at = @now WHERE id = @id RETURNING *;

-- name: CountWorkspacesCreatedBy :one
SELECT count(*)::int FROM workspaces WHERE created_by = @user_id;

-- name: AddWorkspaceMember :exec
INSERT INTO workspace_members (workspace_id, user_id, role, created_at) VALUES (@workspace_id, @user_id, @role, @now)
ON CONFLICT (workspace_id, user_id) DO NOTHING;

-- name: ListUserWorkspaces :many
-- The workspaces a user belongs to, with their role.
SELECT w.*, m.role FROM workspace_members m JOIN workspaces w ON w.id = m.workspace_id
WHERE m.user_id = @user_id
ORDER BY w.created_at;

-- name: ListUserWorkspaceProjects :many
-- Every project in the user's workspaces, for the admin principal.
SELECT p.id, p.workspace_id, m.role, (w.suspended_at IS NOT NULL)::bool AS suspended
FROM workspace_members m JOIN projects p ON p.workspace_id = m.workspace_id JOIN workspaces w ON w.id = m.workspace_id
WHERE m.user_id = @user_id
ORDER BY p.created_at, p.environment DESC, p.id;

-- name: ListWorkspaceMembers :many
SELECT m.user_id, m.role, m.created_at, u.email, u.display_name
FROM workspace_members m JOIN users u ON u.id = m.user_id
WHERE m.workspace_id = @workspace_id
ORDER BY m.created_at;

-- name: GetWorkspaceMemberForUpdate :one
SELECT * FROM workspace_members WHERE workspace_id = @workspace_id AND user_id = @user_id FOR UPDATE;

-- name: SetWorkspaceMemberRole :exec
UPDATE workspace_members SET role = @role WHERE workspace_id = @workspace_id AND user_id = @user_id;

-- name: RemoveWorkspaceMember :execrows
DELETE FROM workspace_members WHERE workspace_id = @workspace_id AND user_id = @user_id;

-- name: CountWorkspaceOwners :one
SELECT count(*)::int FROM workspace_members WHERE workspace_id = @workspace_id AND role = 'owner';

-- name: CountWorkspaceSeats :one
-- Members plus invitations still open, which hold a seat until they lapse.
SELECT ((SELECT count(*) FROM workspace_members m WHERE m.workspace_id = @workspace_id)
      + (SELECT count(*) FROM workspace_invites i WHERE i.workspace_id = @workspace_id AND i.accepted_at IS NULL AND i.expires_at > @now))::int;

-- name: CreateWorkspaceInvite :one
INSERT INTO workspace_invites (id, workspace_id, email, role, token_hash, invited_by, created_at, expires_at)
VALUES (@id, @workspace_id, @email, @role, @token_hash, @invited_by, @now, @expires_at)
RETURNING *;

-- name: ListWorkspaceInvites :many
SELECT id, workspace_id, email, role, created_at, expires_at FROM workspace_invites
WHERE workspace_id = @workspace_id AND accepted_at IS NULL AND expires_at > @now
ORDER BY created_at DESC;

-- name: OpenInviteExists :one
SELECT EXISTS (SELECT 1 FROM workspace_invites
               WHERE workspace_id = @workspace_id AND lower(email) = lower(@email) AND accepted_at IS NULL AND expires_at > @now);

-- name: DeleteWorkspaceInvite :execrows
DELETE FROM workspace_invites WHERE id = @id AND workspace_id = @workspace_id AND accepted_at IS NULL;

-- name: GetWorkspaceInviteByHashForUpdate :one
SELECT * FROM workspace_invites WHERE token_hash = @token_hash FOR UPDATE;

-- name: AcceptWorkspaceInvite :exec
UPDATE workspace_invites SET accepted_at = @now WHERE id = @id;

-- name: CreateWorkspaceProject :one
INSERT INTO projects (id, slug, name, workspace_id, environment, production_id, created_at, updated_at)
VALUES (@id, @slug, @name, @workspace_id, @environment, @production_id, @now, @now)
RETURNING *;

-- name: CountWorkspaceProjects :one
-- Projects count once, whatever their environments.
SELECT count(*)::int FROM projects WHERE workspace_id = @workspace_id AND environment = 'production';

-- name: ListWorkspaceProjects :many
SELECT * FROM projects WHERE workspace_id = @workspace_id ORDER BY created_at, environment DESC;

-- name: ProjectQuotaInfo :one
-- What a project's plan limits depend on.
SELECT p.environment, p.workspace_id, w.plan
FROM projects p LEFT JOIN workspaces w ON w.id = p.workspace_id
WHERE p.id = @id;

-- name: CountWorkspaceMonthlyActiveUsers :one
-- Distinct users active since @since in the workspace's production
-- environments.
SELECT count(DISTINCT d.user_id)::int
FROM user_active_days d JOIN projects p ON p.id = d.project_id
WHERE p.workspace_id = @workspace_id AND p.environment = 'production' AND d.day >= @since::date;

-- name: WorkspaceMonthlyActiveUsersByProject :many
SELECT p.id, count(DISTINCT d.user_id)::int AS users
FROM projects p LEFT JOIN user_active_days d ON d.project_id = p.id AND d.day >= @since::date
WHERE p.workspace_id = @workspace_id AND p.environment = 'production'
GROUP BY p.id;

-- name: CountProjectUsers :one
SELECT count(*)::int FROM users WHERE project_id = @project_id AND deleted_at IS NULL;

-- name: GetDevelopmentProject :one
SELECT * FROM projects WHERE production_id = @production_id;
