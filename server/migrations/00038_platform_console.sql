-- +goose Up
-- The platform console (hosted mode): the deployment's operators can
-- suspend a customer's workspace. Its members lose the Admin API and its
-- projects' end users can't sign up, sign in or refresh until it's lifted.
ALTER TABLE workspaces
    ADD COLUMN suspended_at     timestamptz,
    ADD COLUMN suspended_reason text CHECK (char_length(suspended_reason) <= 500);
CREATE INDEX workspaces_suspended_idx ON workspaces (suspended_at) WHERE suspended_at IS NOT NULL;
CREATE INDEX workspaces_created_idx ON workspaces (created_at);

-- +goose Down
DROP INDEX workspaces_created_idx;
DROP INDEX workspaces_suspended_idx;
ALTER TABLE workspaces
    DROP COLUMN suspended_reason,
    DROP COLUMN suspended_at;
