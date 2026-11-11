-- +goose Up
-- GAP-031. A project with its own issuer may be served on a domain of its
-- own (TLS is terminated in front of Og-Auth); its issuer is then
-- https://{custom_domain}. Apps carry an appearance (logo, colours, locale,
-- text) that the hosted pages and the SDK components apply.
ALTER TABLE projects ADD COLUMN custom_domain citext UNIQUE;
ALTER TABLE apps ADD COLUMN appearance jsonb NOT NULL DEFAULT '{}';

-- +goose Down
ALTER TABLE apps DROP COLUMN appearance;
ALTER TABLE projects DROP COLUMN custom_domain;
