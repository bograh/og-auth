-- +goose Up
-- Passkeys (AUTH-9) live in mfa_factors with type 'webauthn'. public_key
-- holds the full credential record as JSON (public data only); the
-- credential ID is indexed for discoverable sign-in.
ALTER TABLE mfa_factors ADD COLUMN credential_id bytea;
CREATE UNIQUE INDEX mfa_factors_credential_id_key ON mfa_factors (credential_id) WHERE credential_id IS NOT NULL;

-- +goose Down
DROP INDEX mfa_factors_credential_id_key;
ALTER TABLE mfa_factors DROP COLUMN credential_id;
