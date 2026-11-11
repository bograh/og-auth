-- +goose Up
-- SAML service provider additions (GAP-026).
-- IdP-initiated sign-in: unsolicited responses are accepted only when a
-- connection names the app (and its redirect URI) they sign in to.
ALTER TABLE saml_connections ADD COLUMN idp_initiated_app_id uuid REFERENCES apps (id) ON DELETE SET NULL;
ALTER TABLE saml_connections ADD COLUMN idp_initiated_redirect_uri text;
-- The connection's own SP key: decrypts encrypted assertions, and signs
-- AuthnRequests (when sign_requests) and logout responses.
ALTER TABLE saml_connections ADD COLUMN sign_requests boolean NOT NULL DEFAULT false;
ALTER TABLE saml_connections ADD COLUMN sp_private_key_encrypted bytea;
ALTER TABLE saml_connections ADD COLUMN sp_certificate text;
-- Where the IdP takes logout responses (single logout).
ALTER TABLE saml_connections ADD COLUMN idp_slo_url text;

-- +goose Down
ALTER TABLE saml_connections DROP COLUMN idp_slo_url;
ALTER TABLE saml_connections DROP COLUMN sp_certificate;
ALTER TABLE saml_connections DROP COLUMN sp_private_key_encrypted;
ALTER TABLE saml_connections DROP COLUMN sign_requests;
ALTER TABLE saml_connections DROP COLUMN idp_initiated_redirect_uri;
ALTER TABLE saml_connections DROP COLUMN idp_initiated_app_id;
