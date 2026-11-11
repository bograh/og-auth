-- +goose Up
-- Per-project overrides of deployment settings (GAP-021). Only the fields
-- listed in service.ProjectSettings are read, each validated on write; an
-- absent field means the deployment's value.
ALTER TABLE projects ADD COLUMN settings jsonb NOT NULL DEFAULT '{}';

-- +goose Down
ALTER TABLE projects DROP COLUMN settings;
