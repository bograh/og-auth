-- +goose Up
-- Contract step for 00012 (GAP-023). The project_id DEFAULTs let pods of
-- the release before tenancy keep writing during a rolling upgrade. No
-- release since has needed them, and they could hide a query that forgets
-- its project: without them, such a query fails instead of writing into
-- the default project.
-- +goose StatementBegin
DO $$
DECLARE r record;
BEGIN
    FOR r IN SELECT table_name FROM information_schema.columns
             WHERE table_schema = current_schema() AND column_name = 'project_id' AND column_default IS NOT NULL
    LOOP
        EXECUTE format('ALTER TABLE %I ALTER COLUMN project_id DROP DEFAULT', r.table_name);
    END LOOP;
END $$;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['users', 'apps', 'oauth_providers', 'api_keys', 'organizations', 'roles', 'permissions',
        'webhook_endpoints', 'outbox_events', 'email_templates', 'role_permissions', 'user_roles', 'memberships',
        'org_invitations', 'sessions', 'identities', 'verification_tokens']
    LOOP
        EXECUTE format('ALTER TABLE %I ALTER COLUMN project_id SET DEFAULT %L', t, '00000000-0000-0000-0000-000000000001');
    END LOOP;
END $$;
-- +goose StatementEnd
