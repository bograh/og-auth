-- name: GetEmailTemplate :one
SELECT * FROM email_templates WHERE project_id = @project_id AND kind = @kind;

-- name: ListEmailTemplates :many
SELECT * FROM email_templates WHERE project_id = @project_id ORDER BY kind;

-- name: UpsertEmailTemplate :one
INSERT INTO email_templates (project_id, kind, subject, text_body, html_body, updated_by, updated_at)
VALUES (@project_id, @kind, sqlc.narg('subject'), sqlc.narg('text_body'), sqlc.narg('html_body'), sqlc.narg('updated_by'), @now)
ON CONFLICT (project_id, kind) DO UPDATE SET subject = EXCLUDED.subject, text_body = EXCLUDED.text_body,
    html_body = EXCLUDED.html_body, updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at
RETURNING *;

-- name: DeleteEmailTemplate :execrows
DELETE FROM email_templates WHERE project_id = @project_id AND kind = @kind;
