-- +goose Up
-- Client credentials grant (M2M-2). A machine app (type m2m) authenticates
-- at /oauth2/token with its client secret and receives a short-lived access
-- token for audience, carrying a subset of allowed_scopes. No session and no
-- refresh token exist for machine clients.
ALTER TABLE apps
    ADD COLUMN audience text CHECK (audience IS NULL OR length(audience) BETWEEN 1 AND 2048),
    ADD COLUMN allowed_scopes text[] NOT NULL DEFAULT '{}';

-- Machine clients appear in the audit log as themselves.
ALTER TABLE audit_events DROP CONSTRAINT audit_events_actor_type_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_actor_type_check
    CHECK (actor_type IN ('user', 'admin', 'api_key', 'system', 'anonymous', 'app'));

-- +goose Down
UPDATE audit_events SET actor_type = 'system' WHERE actor_type = 'app';
ALTER TABLE audit_events DROP CONSTRAINT audit_events_actor_type_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_actor_type_check
    CHECK (actor_type IN ('user', 'admin', 'api_key', 'system', 'anonymous'));
ALTER TABLE apps DROP COLUMN allowed_scopes, DROP COLUMN audience;
