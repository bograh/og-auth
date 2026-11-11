-- +goose Up
-- Opt-in per-project issuers (GAP-022). A project with own_issuer signs its
-- tokens as {public_url}/p/{slug} with its own key ring: signing keys whose
-- project_id is the project's. Keys with no project_id are the shared ring,
-- used by every other project, as before.
ALTER TABLE projects ADD COLUMN own_issuer boolean NOT NULL DEFAULT false;
ALTER TABLE signing_keys ADD COLUMN project_id uuid REFERENCES projects (id) ON DELETE CASCADE;
DROP INDEX signing_keys_one_active_key;
DROP INDEX signing_keys_one_next_key;
-- One active key and one successor per ring.
CREATE UNIQUE INDEX signing_keys_one_active_key ON signing_keys (COALESCE(project_id, '00000000-0000-0000-0000-000000000000'::uuid)) WHERE status = 'active';
CREATE UNIQUE INDEX signing_keys_one_next_key ON signing_keys (COALESCE(project_id, '00000000-0000-0000-0000-000000000000'::uuid)) WHERE status = 'next';

-- +goose Down
DELETE FROM signing_keys WHERE project_id IS NOT NULL;
DROP INDEX signing_keys_one_active_key;
DROP INDEX signing_keys_one_next_key;
CREATE UNIQUE INDEX signing_keys_one_active_key ON signing_keys ((true)) WHERE status = 'active';
CREATE UNIQUE INDEX signing_keys_one_next_key ON signing_keys ((true)) WHERE status = 'next';
ALTER TABLE signing_keys DROP COLUMN project_id;
ALTER TABLE projects DROP COLUMN own_issuer;
