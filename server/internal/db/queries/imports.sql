-- name: CreateUserImport :one
INSERT INTO user_imports (id, project_id, status, format, total, failed, errors, payload, actor_type, actor_id, created_at, updated_at)
VALUES (@id, @project_id, 'queued', @format, @total, @failed, @errors, @payload, @actor_type, @actor_id, @now, @now)
RETURNING *;

-- name: GetUserImport :one
SELECT * FROM user_imports WHERE id = @id AND project_id = @project_id;

-- name: GetUserImportForWork :one
-- The import job: no project yet, it comes from the row.
SELECT * FROM user_imports WHERE id = @id;

-- name: ListUserImports :many
SELECT * FROM user_imports WHERE project_id = @project_id ORDER BY created_at DESC, id DESC LIMIT @lim;

-- name: UpdateUserImportProgress :exec
UPDATE user_imports
SET status = 'running', processed = @processed, created = @created, skipped = @skipped, failed = @failed,
    errors = @errors, updated_at = @now
WHERE id = @id;

-- name: FinishUserImport :exec
UPDATE user_imports
SET status = @status, payload = NULL, finished_at = @now::timestamptz, updated_at = @now::timestamptz
WHERE id = @id;
