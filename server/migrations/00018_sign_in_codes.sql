-- +goose Up
-- One-time sign-in codes by SMS (AUTH-5) go only to numbers the user has
-- verified. A verified number belongs to one account per project, so a code
-- can never be ambiguous about whose account it opens.
ALTER TABLE users ADD COLUMN phone_verified_at timestamptz;
CREATE UNIQUE INDEX users_verified_phone_key ON users (project_id, phone)
    WHERE phone_verified_at IS NOT NULL AND deleted_at IS NULL;

-- +goose Down
DROP INDEX users_verified_phone_key;
ALTER TABLE users DROP COLUMN phone_verified_at;
