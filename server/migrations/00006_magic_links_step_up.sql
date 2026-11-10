-- +goose Up
-- Magic links can sign up a new address, which has no user row yet.
ALTER TABLE verification_tokens ALTER COLUMN user_id DROP NOT NULL;
ALTER TABLE verification_tokens ADD CONSTRAINT verification_tokens_user_required
    CHECK (user_id IS NOT NULL OR purpose = 'magic_link');

-- When the user last actively authenticated in this session (AUTH-12).
-- Starts at sign-in and moves forward on re-authentication (step-up).
ALTER TABLE sessions ADD COLUMN auth_time timestamptz;
UPDATE sessions SET auth_time = created_at;
ALTER TABLE sessions ALTER COLUMN auth_time SET NOT NULL;
ALTER TABLE sessions ALTER COLUMN auth_time SET DEFAULT now();

-- Impersonation (USR-5): the operator acting as the user. Visible to the
-- user in their session list.
ALTER TABLE sessions ADD COLUMN impersonator_id uuid REFERENCES users (id) ON DELETE SET NULL;

-- +goose Down
ALTER TABLE sessions DROP COLUMN impersonator_id;
ALTER TABLE sessions DROP COLUMN auth_time;
DELETE FROM verification_tokens WHERE user_id IS NULL;
ALTER TABLE verification_tokens DROP CONSTRAINT verification_tokens_user_required;
ALTER TABLE verification_tokens ALTER COLUMN user_id SET NOT NULL;
