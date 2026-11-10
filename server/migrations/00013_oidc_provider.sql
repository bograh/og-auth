-- +goose Up
-- Og-Auth as an OpenID Connect provider (AUTH-13): third-party apps sign
-- users in with "Sign in with <your product>".
--
-- A relying party is an app of type 'oidc'. It is confidential when it has
-- a client secret (client_secret_hash), public otherwise (PKCE only).
ALTER TABLE apps DROP CONSTRAINT apps_type_check,
                 ADD CONSTRAINT apps_type_check CHECK (type IN ('spa', 'web', 'native', 'm2m', 'oidc'));

-- Sessions created for a relying party carry the scopes the user granted.
-- NULL for first-party sessions. A delegated session never opens the user
-- API (/v1/me and friends), only userinfo.
ALTER TABLE sessions ADD COLUMN scopes text[];

-- Where users sign in and consent during an authorization request: a
-- first-party app of the project (its app_url), built with the SDK
-- components. Without one, the project cannot act as a provider.
ALTER TABLE projects ADD COLUMN portal_app_id uuid,
    ADD CONSTRAINT projects_portal_app_fkey FOREIGN KEY (id, portal_app_id)
        REFERENCES apps (project_id, id) ON DELETE SET NULL (portal_app_id);

-- Consent a user gave a relying party, so it is asked once, not per sign-in.
CREATE TABLE oauth_consents (
    project_id uuid        NOT NULL,
    user_id    uuid        NOT NULL,
    app_id     uuid        NOT NULL,
    scopes     text[]      NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, app_id),
    CONSTRAINT oauth_consents_user_fkey FOREIGN KEY (project_id, user_id) REFERENCES users (project_id, id) ON DELETE CASCADE,
    CONSTRAINT oauth_consents_app_fkey FOREIGN KEY (project_id, app_id) REFERENCES apps (project_id, id) ON DELETE CASCADE
);

-- +goose Down
DROP TABLE oauth_consents;
ALTER TABLE projects DROP CONSTRAINT projects_portal_app_fkey, DROP COLUMN portal_app_id;
ALTER TABLE sessions DROP COLUMN scopes;
DELETE FROM apps WHERE type = 'oidc';
ALTER TABLE apps DROP CONSTRAINT apps_type_check,
                 ADD CONSTRAINT apps_type_check CHECK (type IN ('spa', 'web', 'native', 'm2m'));
