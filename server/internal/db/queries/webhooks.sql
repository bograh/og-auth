-- name: InsertOutboxEvent :exec
INSERT INTO outbox_events (id, project_id, type, payload, occurred_at) VALUES (@id, @project_id, @type, @payload, @occurred_at);

-- name: GetOutboxEvent :one
SELECT * FROM outbox_events WHERE id = @id;

-- name: MarkOutboxDispatched :exec
UPDATE outbox_events SET dispatched_at = @now WHERE id = @id;

-- name: ListUndispatchedEvents :many
-- Safety net: events whose dispatch job never ran.
SELECT id FROM outbox_events WHERE dispatched_at IS NULL AND occurred_at < @before ORDER BY occurred_at LIMIT 500;

-- name: DeleteOldOutboxEvents :execrows
DELETE FROM outbox_events WHERE occurred_at < @before;

-- name: CreateWebhookEndpoint :one
INSERT INTO webhook_endpoints (id, project_id, url, description, secret_encrypted, event_types, enabled, created_at, updated_at)
VALUES (@id, @project_id, @url, @description, @secret_encrypted, @event_types, @enabled, @now, @now)
RETURNING *;

-- name: GetWebhookEndpoint :one
SELECT * FROM webhook_endpoints WHERE id = @id AND project_id = @project_id;

-- name: ListWebhookEndpoints :many
SELECT * FROM webhook_endpoints WHERE project_id = @project_id ORDER BY created_at;

-- name: ListEndpointsForEvent :many
SELECT * FROM webhook_endpoints
WHERE project_id = @project_id AND enabled AND (cardinality(event_types) = 0 OR @type::text = ANY (event_types));

-- name: UpdateWebhookEndpoint :one
UPDATE webhook_endpoints SET
    url = COALESCE(sqlc.narg('url'), url),
    description = COALESCE(sqlc.narg('description'), description),
    event_types = COALESCE(sqlc.narg('event_types')::text[], event_types),
    enabled = COALESCE(sqlc.narg('enabled'), enabled),
    secret_encrypted = COALESCE(sqlc.narg('secret_encrypted'), secret_encrypted),
    updated_at = @now
WHERE id = @id AND project_id = @project_id
RETURNING *;

-- name: DeleteWebhookEndpoint :execrows
DELETE FROM webhook_endpoints WHERE id = @id AND project_id = @project_id;

-- name: CreateWebhookDelivery :one
INSERT INTO webhook_deliveries (id, endpoint_id, event_id, created_at, updated_at)
VALUES (@id, @endpoint_id, @event_id, @now, @now)
RETURNING *;

-- name: GetWebhookDelivery :one
-- Internal (delivery jobs). Admin paths use GetProjectWebhookDelivery.
SELECT * FROM webhook_deliveries WHERE id = @id;

-- name: GetProjectWebhookDelivery :one
SELECT d.* FROM webhook_deliveries d JOIN webhook_endpoints w ON w.id = d.endpoint_id
WHERE d.id = @id AND w.project_id = @project_id;

-- name: RecordDeliveryAttempt :exec
UPDATE webhook_deliveries SET
    status = @status, attempts = attempts + 1, last_status_code = sqlc.narg('status_code'),
    last_error = sqlc.narg('error'), updated_at = @now,
    delivered_at = CASE WHEN @status = 'succeeded' THEN @now ELSE delivered_at END
WHERE id = @id;

-- name: MarkDeliveryDead :exec
UPDATE webhook_deliveries SET status = 'dead', updated_at = @now WHERE id = @id;

-- name: ListWebhookDeliveries :many
SELECT d.*, e.type AS event_type FROM webhook_deliveries d JOIN outbox_events e ON e.id = d.event_id
WHERE d.endpoint_id = @endpoint_id
ORDER BY d.created_at DESC
LIMIT @lim;

-- name: UpsertProjectHook :one
-- app_id NULL is the project's hook; an app's hook overrides it.
INSERT INTO project_hooks (project_id, kind, app_id, url, secret_encrypted, timeout_ms, fail_open, enabled, cache_seconds, created_at, updated_at)
VALUES (@project_id, @kind, sqlc.narg('app_id'), @url, @secret_encrypted, @timeout_ms, @fail_open, @enabled, @cache_seconds, @now, @now)
ON CONFLICT (project_id, kind, COALESCE(app_id, '00000000-0000-0000-0000-000000000000'::uuid)) DO UPDATE SET
    url = EXCLUDED.url, secret_encrypted = EXCLUDED.secret_encrypted, timeout_ms = EXCLUDED.timeout_ms,
    fail_open = EXCLUDED.fail_open, enabled = EXCLUDED.enabled, cache_seconds = EXCLUDED.cache_seconds, updated_at = EXCLUDED.updated_at
RETURNING *;

-- name: GetProjectHook :one
-- Exactly one hook: the project's (app_id NULL) or one app's.
SELECT * FROM project_hooks WHERE project_id = @project_id AND kind = @kind AND app_id IS NOT DISTINCT FROM sqlc.narg('app_id')::uuid;

-- name: GetEffectiveHook :one
-- The hook that applies to an app: its own if it has one, else the project's.
SELECT * FROM project_hooks
WHERE project_id = @project_id AND kind = @kind AND (app_id = sqlc.narg('app_id')::uuid OR app_id IS NULL)
ORDER BY app_id NULLS LAST
LIMIT 1;

-- name: ListProjectHooks :many
SELECT * FROM project_hooks WHERE project_id = @project_id ORDER BY kind, app_id NULLS FIRST;

-- name: DeleteProjectHook :execrows
DELETE FROM project_hooks WHERE project_id = @project_id AND kind = @kind AND app_id IS NOT DISTINCT FROM sqlc.narg('app_id')::uuid;
