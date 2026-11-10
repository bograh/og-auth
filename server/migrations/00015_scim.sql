-- +goose Up
-- SCIM 2.0 provisioning (RFC 7644): the IdP behind a SAML connection
-- creates, updates and deactivates that connection's users. The token is
-- stored hashed; it sees only users whose email is in the connection's
-- domains, the same boundary SAML sign-in uses.
ALTER TABLE saml_connections ADD COLUMN scim_token_hash bytea;
CREATE UNIQUE INDEX saml_connections_scim_token_key ON saml_connections (scim_token_hash) WHERE scim_token_hash IS NOT NULL;

-- +goose Down
DROP INDEX saml_connections_scim_token_key;
ALTER TABLE saml_connections DROP COLUMN scim_token_hash;
