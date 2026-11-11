-- +goose Up
-- Hooks per app (GAP-028): a hook with an app_id applies to that app and
-- overrides the project's. cache_seconds lets pre_token answers be reused
-- for a session's refreshes.
ALTER TABLE project_hooks DROP CONSTRAINT project_hooks_pkey;
ALTER TABLE project_hooks ADD COLUMN app_id uuid REFERENCES apps (id) ON DELETE CASCADE;
ALTER TABLE project_hooks ADD COLUMN cache_seconds integer NOT NULL DEFAULT 0 CHECK (cache_seconds BETWEEN 0 AND 3600);
CREATE UNIQUE INDEX project_hooks_key ON project_hooks (project_id, kind, COALESCE(app_id, '00000000-0000-0000-0000-000000000000'::uuid));

-- +goose Down
DELETE FROM project_hooks WHERE app_id IS NOT NULL;
DROP INDEX project_hooks_key;
ALTER TABLE project_hooks DROP COLUMN cache_seconds;
ALTER TABLE project_hooks DROP COLUMN app_id;
ALTER TABLE project_hooks ADD PRIMARY KEY (project_id, kind);
