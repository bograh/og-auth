-- +goose Up
-- MFA enforcement (AUTH-11). Two-step verification is required for a user
-- when the app they sign in to requires it, when they hold a global role
-- that requires it, or when they belong to an organization that requires
-- it or hold a role in one that does. A user caught by a policy who has no
-- second factor must enroll one before any session starts.
ALTER TABLE apps
    ADD COLUMN mfa_policy text NOT NULL DEFAULT 'optional' CHECK (mfa_policy IN ('optional', 'required'));
ALTER TABLE roles ADD COLUMN requires_mfa boolean NOT NULL DEFAULT false;
ALTER TABLE organizations ADD COLUMN requires_mfa boolean NOT NULL DEFAULT false;

-- +goose Down
ALTER TABLE organizations DROP COLUMN requires_mfa;
ALTER TABLE roles DROP COLUMN requires_mfa;
ALTER TABLE apps DROP COLUMN mfa_policy;
