-- +goose Up
-- More social sign-in providers (AUTH-6, AUTH-7): Microsoft and Apple
-- presets, and generic OpenID Connect providers configured by issuer.
--
-- A generic provider is addressed by its slug (the {provider} in
-- /v1/oauth/{provider}/...) and shown with its name. settings holds what a
-- preset needs beyond a client ID and secret: Microsoft's tenant, Apple's
-- team and key IDs (the Apple "secret" is the private key, sealed as usual).
ALTER TABLE oauth_providers
    ADD COLUMN slug text CHECK (slug IS NULL OR (slug ~ '^[a-z0-9][a-z0-9-]{1,39}$'
        AND slug NOT IN ('google', 'github', 'microsoft', 'apple'))),
    ADD COLUMN name text CHECK (name IS NULL OR length(name) BETWEEN 1 AND 100),
    ADD COLUMN issuer text CHECK (issuer IS NULL OR length(issuer) BETWEEN 8 AND 2048),
    ADD COLUMN settings jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(settings) = 'object'),
    ADD CONSTRAINT oauth_providers_oidc_fields CHECK ((type = 'oidc') = (slug IS NOT NULL AND name IS NOT NULL AND issuer IS NOT NULL));
CREATE UNIQUE INDEX oauth_providers_slug_key ON oauth_providers (project_id, slug) WHERE slug IS NOT NULL;

-- +goose Down
DROP INDEX oauth_providers_slug_key;
ALTER TABLE oauth_providers DROP CONSTRAINT oauth_providers_oidc_fields,
    DROP COLUMN settings, DROP COLUMN issuer, DROP COLUMN name, DROP COLUMN slug;
