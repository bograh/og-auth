-- The platform console: the deployment's operators look across every
-- customer workspace (hosted mode).

-- name: PlatformListWorkspaces :many
-- Every workspace, newest first, optionally matching @query (in the name,
-- the slug or a member's email) and filtered on suspension.
SELECT w.*,
       (SELECT count(*) FROM workspace_members m WHERE m.workspace_id = w.id)::int AS members,
       (SELECT count(*) FROM projects p WHERE p.workspace_id = w.id AND p.environment = 'production')::int AS projects
FROM workspaces w
WHERE (@query::text = ''
       OR strpos(lower(w.name), lower(@query::text)) > 0
       OR strpos(w.slug, lower(@query::text)) > 0
       OR EXISTS (SELECT 1 FROM workspace_members m JOIN users u ON u.id = m.user_id
                  WHERE m.workspace_id = w.id AND strpos(lower(u.email::text), lower(@query::text)) > 0))
  AND (sqlc.narg(suspended)::bool IS NULL OR (w.suspended_at IS NOT NULL) = sqlc.narg(suspended)::bool)
ORDER BY w.created_at DESC, w.id DESC
LIMIT 500;

-- name: PlatformWorkspacesByPlan :many
SELECT plan, count(*)::int AS workspaces, (count(*) FILTER (WHERE suspended_at IS NOT NULL))::int AS suspended
FROM workspaces
GROUP BY plan;

-- name: PlatformNewWorkspacesByDay :many
-- Workspaces created per UTC day since @since.
SELECT (created_at AT TIME ZONE 'UTC')::date AS day, count(*)::int AS workspaces
FROM workspaces
WHERE created_at >= @since
GROUP BY 1
ORDER BY 1;

-- name: PlatformMonthlyActiveUsers :one
-- Distinct users active since @since across every workspace's production
-- environments.
SELECT count(DISTINCT d.user_id)::int
FROM user_active_days d JOIN projects p ON p.id = d.project_id
WHERE p.workspace_id IS NOT NULL AND p.environment = 'production' AND d.day >= @since::date;

-- name: PlatformTopWorkspacesByMAU :many
SELECT w.id, w.slug, w.name, w.plan, w.suspended_at, count(DISTINCT d.user_id)::int AS monthly_active_users
FROM workspaces w
JOIN projects p ON p.workspace_id = w.id AND p.environment = 'production'
JOIN user_active_days d ON d.project_id = p.id AND d.day >= @since::date
GROUP BY w.id
ORDER BY monthly_active_users DESC, w.id
LIMIT 10;

-- name: PlatformWorkspaceProjectUsers :many
-- Each of a workspace's projects (both environments) with its user count.
SELECT p.id, (SELECT count(*) FROM users u WHERE u.project_id = p.id AND u.deleted_at IS NULL)::int AS users
FROM projects p
WHERE p.workspace_id = @workspace_id;

-- name: SuspendWorkspace :one
UPDATE workspaces SET suspended_at = @now::timestamptz, suspended_reason = @reason::text, updated_at = @now::timestamptz
WHERE id = @id
RETURNING *;

-- name: UnsuspendWorkspace :one
UPDATE workspaces SET suspended_at = NULL, suspended_reason = NULL, updated_at = @now
WHERE id = @id
RETURNING *;

-- name: ProjectSuspended :one
-- Whether the workspace owning a project is suspended (false outside
-- workspaces).
SELECT COALESCE(w.suspended_at IS NOT NULL, false)::bool
FROM projects p LEFT JOIN workspaces w ON w.id = p.workspace_id
WHERE p.id = @id;

-- name: DeleteWorkspace :execrows
DELETE FROM workspaces WHERE id = @id;

-- name: PlatformSearchAccounts :many
-- Dashboard accounts (users of @project_id, the default project) whose
-- email starts with @prefix (LIKE-escaped by the caller).
SELECT u.id, u.email, u.display_name, u.status, u.admin_role, u.operator_restricted, u.email_verified_at, u.created_at
FROM users u
WHERE u.project_id = @project_id AND u.deleted_at IS NULL
  AND lower(u.email::text) LIKE lower(@prefix::text) || '%'
ORDER BY u.email
LIMIT 50;

-- name: PlatformAccountWorkspaces :many
SELECT m.user_id, m.role, w.id, w.slug, w.name, w.plan, w.suspended_at
FROM workspace_members m JOIN workspaces w ON w.id = m.workspace_id
WHERE m.user_id = ANY(@user_ids::uuid[])
ORDER BY w.created_at;
