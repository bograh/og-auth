-- +goose Up
-- Multi-project tenancy: one deployment hosts several isolated user pools.
-- Everything a project owns carries project_id; uniqueness that used to be
-- global (email, org slug, role key, ...) is now per project.
--
-- Existing data moves into the "default" project, which also holds the
-- dashboard operators. Its ID is fixed so the column defaults below work
-- without a lookup.
--
-- The DEFAULTs exist for expand/contract: pods still running the previous
-- release keep working during a rolling upgrade, writing into the default
-- project (the only one that exists until the new release creates more).
-- Current code always sets project_id explicitly; a test checks every
-- INSERT. They can be dropped in a later release.
CREATE TABLE projects (
    id         uuid PRIMARY KEY,
    slug       text        NOT NULL CHECK (slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    name       text        NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT projects_slug_key UNIQUE (slug)
);
INSERT INTO projects (id, slug, name) VALUES ('00000000-0000-0000-0000-000000000001', 'default', 'Default');

-- Root tables.
ALTER TABLE users            ADD COLUMN project_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES projects (id) ON DELETE CASCADE;
ALTER TABLE apps             ADD COLUMN project_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES projects (id) ON DELETE CASCADE;
ALTER TABLE oauth_providers  ADD COLUMN project_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES projects (id) ON DELETE CASCADE;
ALTER TABLE api_keys         ADD COLUMN project_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES projects (id) ON DELETE CASCADE;
ALTER TABLE organizations    ADD COLUMN project_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES projects (id) ON DELETE CASCADE;
ALTER TABLE roles            ADD COLUMN project_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES projects (id) ON DELETE CASCADE;
ALTER TABLE permissions      ADD COLUMN project_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES projects (id) ON DELETE CASCADE;
ALTER TABLE webhook_endpoints ADD COLUMN project_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES projects (id) ON DELETE CASCADE;
ALTER TABLE outbox_events    ADD COLUMN project_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES projects (id) ON DELETE CASCADE;
ALTER TABLE email_templates  ADD COLUMN project_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES projects (id) ON DELETE CASCADE;
-- NULL: an instance-wide kill switch, which applies to every project.
ALTER TABLE revocation_epochs ADD COLUMN project_id uuid REFERENCES projects (id) ON DELETE CASCADE;
-- NULL: an instance-level event (signing keys, projects themselves). No FK:
-- the audit log outlives what it describes.
ALTER TABLE audit_events     ADD COLUMN project_id uuid;
CREATE INDEX audit_events_project_idx ON audit_events (project_id, occurred_at DESC);

-- Composite keys, so child rows can reference (project_id, id) and the
-- database itself refuses links across projects.
ALTER TABLE users         ADD CONSTRAINT users_project_id_id_key UNIQUE (project_id, id);
ALTER TABLE apps          ADD CONSTRAINT apps_project_id_id_key UNIQUE (project_id, id);
ALTER TABLE organizations ADD CONSTRAINT organizations_project_id_id_key UNIQUE (project_id, id);
ALTER TABLE roles         ADD CONSTRAINT roles_project_id_id_key UNIQUE (project_id, id);

-- Per-project uniqueness.
DROP INDEX users_email_live_key;
CREATE UNIQUE INDEX users_email_live_key ON users (project_id, email) WHERE deleted_at IS NULL;
DROP INDEX oauth_providers_builtin_type_key;
CREATE UNIQUE INDEX oauth_providers_builtin_type_key ON oauth_providers (project_id, type) WHERE type <> 'oidc';
ALTER TABLE organizations DROP CONSTRAINT organizations_slug_key,
                          ADD CONSTRAINT organizations_slug_key UNIQUE (project_id, slug);
ALTER TABLE roles DROP CONSTRAINT roles_key_key,
                  ADD CONSTRAINT roles_key_key UNIQUE (project_id, key);
ALTER TABLE email_templates DROP CONSTRAINT email_templates_pkey,
                            ADD PRIMARY KEY (project_id, kind);
CREATE INDEX webhook_endpoints_project_idx ON webhook_endpoints (project_id);

-- Permissions are keyed by (project, key); role_permissions follows.
ALTER TABLE role_permissions DROP CONSTRAINT role_permissions_permission_fkey,
                             DROP CONSTRAINT role_permissions_role_id_fkey,
                             DROP CONSTRAINT role_permissions_pkey;
ALTER TABLE permissions DROP CONSTRAINT permissions_pkey,
                        ADD PRIMARY KEY (project_id, key);
ALTER TABLE role_permissions
    ADD COLUMN project_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001',
    ADD PRIMARY KEY (role_id, permission),
    ADD CONSTRAINT role_permissions_role_fkey FOREIGN KEY (project_id, role_id)
        REFERENCES roles (project_id, id) ON DELETE CASCADE,
    ADD CONSTRAINT role_permissions_permission_fkey FOREIGN KEY (project_id, permission)
        REFERENCES permissions (project_id, key) ON DELETE CASCADE ON UPDATE CASCADE;

-- Child tables that are looked up on their own, or that join two parents
-- which must be in the same project.
ALTER TABLE user_roles
    ADD COLUMN project_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001',
    DROP CONSTRAINT user_roles_user_id_fkey,
    DROP CONSTRAINT user_roles_role_id_fkey,
    ADD CONSTRAINT user_roles_user_fkey FOREIGN KEY (project_id, user_id) REFERENCES users (project_id, id) ON DELETE CASCADE,
    ADD CONSTRAINT user_roles_role_fkey FOREIGN KEY (project_id, role_id) REFERENCES roles (project_id, id) ON DELETE CASCADE;

ALTER TABLE memberships
    ADD COLUMN project_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001',
    DROP CONSTRAINT memberships_org_id_fkey,
    DROP CONSTRAINT memberships_user_id_fkey,
    DROP CONSTRAINT memberships_role_id_fkey,
    ADD CONSTRAINT memberships_org_fkey FOREIGN KEY (project_id, org_id) REFERENCES organizations (project_id, id) ON DELETE CASCADE,
    ADD CONSTRAINT memberships_user_fkey FOREIGN KEY (project_id, user_id) REFERENCES users (project_id, id) ON DELETE CASCADE,
    ADD CONSTRAINT memberships_role_fkey FOREIGN KEY (project_id, role_id) REFERENCES roles (project_id, id) ON DELETE RESTRICT;

ALTER TABLE org_invitations
    ADD COLUMN project_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001',
    DROP CONSTRAINT org_invitations_org_id_fkey,
    DROP CONSTRAINT org_invitations_role_id_fkey,
    ADD CONSTRAINT org_invitations_org_fkey FOREIGN KEY (project_id, org_id) REFERENCES organizations (project_id, id) ON DELETE CASCADE,
    ADD CONSTRAINT org_invitations_role_fkey FOREIGN KEY (project_id, role_id) REFERENCES roles (project_id, id) ON DELETE CASCADE;

ALTER TABLE sessions
    ADD COLUMN project_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001',
    DROP CONSTRAINT sessions_user_id_fkey,
    DROP CONSTRAINT sessions_app_id_fkey,
    ADD CONSTRAINT sessions_user_fkey FOREIGN KEY (project_id, user_id) REFERENCES users (project_id, id) ON DELETE CASCADE,
    ADD CONSTRAINT sessions_app_fkey FOREIGN KEY (project_id, app_id) REFERENCES apps (project_id, id) ON DELETE CASCADE;
CREATE INDEX sessions_project_active_idx ON sessions (project_id) WHERE revoked_at IS NULL;

ALTER TABLE identities
    ADD COLUMN project_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001',
    DROP CONSTRAINT identities_user_id_fkey,
    DROP CONSTRAINT identities_provider_subject_key,
    ADD CONSTRAINT identities_user_fkey FOREIGN KEY (project_id, user_id) REFERENCES users (project_id, id) ON DELETE CASCADE,
    ADD CONSTRAINT identities_provider_subject_key UNIQUE (project_id, provider, provider_subject);

-- user_id is NULL for magic links to addresses with no account yet, so the
-- project is needed on its own. MATCH SIMPLE skips the check for those.
ALTER TABLE verification_tokens
    ADD COLUMN project_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES projects (id) ON DELETE CASCADE,
    DROP CONSTRAINT verification_tokens_user_id_fkey,
    ADD CONSTRAINT verification_tokens_user_fkey FOREIGN KEY (project_id, user_id) REFERENCES users (project_id, id) ON DELETE CASCADE;

-- +goose Down
-- Only possible while the default project is the only one.
ALTER TABLE verification_tokens DROP CONSTRAINT verification_tokens_user_fkey,
    ADD CONSTRAINT verification_tokens_user_id_fkey FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    DROP COLUMN project_id;
ALTER TABLE identities DROP CONSTRAINT identities_provider_subject_key, DROP CONSTRAINT identities_user_fkey,
    ADD CONSTRAINT identities_user_id_fkey FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    ADD CONSTRAINT identities_provider_subject_key UNIQUE (provider, provider_subject),
    DROP COLUMN project_id;
DROP INDEX sessions_project_active_idx;
ALTER TABLE sessions DROP CONSTRAINT sessions_user_fkey, DROP CONSTRAINT sessions_app_fkey,
    ADD CONSTRAINT sessions_user_id_fkey FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    ADD CONSTRAINT sessions_app_id_fkey FOREIGN KEY (app_id) REFERENCES apps (id) ON DELETE CASCADE,
    DROP COLUMN project_id;
ALTER TABLE org_invitations DROP CONSTRAINT org_invitations_org_fkey, DROP CONSTRAINT org_invitations_role_fkey,
    ADD CONSTRAINT org_invitations_org_id_fkey FOREIGN KEY (org_id) REFERENCES organizations (id) ON DELETE CASCADE,
    ADD CONSTRAINT org_invitations_role_id_fkey FOREIGN KEY (role_id) REFERENCES roles (id) ON DELETE CASCADE,
    DROP COLUMN project_id;
ALTER TABLE memberships DROP CONSTRAINT memberships_org_fkey, DROP CONSTRAINT memberships_user_fkey, DROP CONSTRAINT memberships_role_fkey,
    ADD CONSTRAINT memberships_org_id_fkey FOREIGN KEY (org_id) REFERENCES organizations (id) ON DELETE CASCADE,
    ADD CONSTRAINT memberships_user_id_fkey FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    ADD CONSTRAINT memberships_role_id_fkey FOREIGN KEY (role_id) REFERENCES roles (id) ON DELETE RESTRICT,
    DROP COLUMN project_id;
ALTER TABLE user_roles DROP CONSTRAINT user_roles_user_fkey, DROP CONSTRAINT user_roles_role_fkey,
    ADD CONSTRAINT user_roles_user_id_fkey FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    ADD CONSTRAINT user_roles_role_id_fkey FOREIGN KEY (role_id) REFERENCES roles (id) ON DELETE CASCADE,
    DROP COLUMN project_id;
ALTER TABLE role_permissions DROP CONSTRAINT role_permissions_permission_fkey, DROP CONSTRAINT role_permissions_role_fkey,
    DROP CONSTRAINT role_permissions_pkey, DROP COLUMN project_id;
ALTER TABLE permissions DROP CONSTRAINT permissions_pkey, ADD PRIMARY KEY (key);
ALTER TABLE role_permissions ADD PRIMARY KEY (role_id, permission),
    ADD CONSTRAINT role_permissions_role_id_fkey FOREIGN KEY (role_id) REFERENCES roles (id) ON DELETE CASCADE,
    ADD CONSTRAINT role_permissions_permission_fkey FOREIGN KEY (permission) REFERENCES permissions (key) ON DELETE CASCADE ON UPDATE CASCADE;
DROP INDEX webhook_endpoints_project_idx;
ALTER TABLE email_templates DROP CONSTRAINT email_templates_pkey, ADD PRIMARY KEY (kind);
ALTER TABLE roles DROP CONSTRAINT roles_key_key, ADD CONSTRAINT roles_key_key UNIQUE (key);
ALTER TABLE organizations DROP CONSTRAINT organizations_slug_key, ADD CONSTRAINT organizations_slug_key UNIQUE (slug);
DROP INDEX oauth_providers_builtin_type_key;
CREATE UNIQUE INDEX oauth_providers_builtin_type_key ON oauth_providers (type) WHERE type <> 'oidc';
DROP INDEX users_email_live_key;
CREATE UNIQUE INDEX users_email_live_key ON users (email) WHERE deleted_at IS NULL;
ALTER TABLE roles DROP CONSTRAINT roles_project_id_id_key;
ALTER TABLE organizations DROP CONSTRAINT organizations_project_id_id_key;
ALTER TABLE apps DROP CONSTRAINT apps_project_id_id_key;
ALTER TABLE users DROP CONSTRAINT users_project_id_id_key;
DROP INDEX audit_events_project_idx;
ALTER TABLE audit_events DROP COLUMN project_id;
ALTER TABLE revocation_epochs DROP COLUMN project_id;
ALTER TABLE email_templates DROP COLUMN project_id;
ALTER TABLE outbox_events DROP COLUMN project_id;
ALTER TABLE webhook_endpoints DROP COLUMN project_id;
ALTER TABLE permissions DROP COLUMN project_id;
ALTER TABLE roles DROP COLUMN project_id;
ALTER TABLE organizations DROP COLUMN project_id;
ALTER TABLE api_keys DROP COLUMN project_id;
ALTER TABLE oauth_providers DROP COLUMN project_id;
ALTER TABLE apps DROP COLUMN project_id;
ALTER TABLE users DROP COLUMN project_id;
DROP TABLE projects;
