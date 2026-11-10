-- +goose Up
-- Organizations (USR-10) and roles and permissions (USR-11). Roles are
-- defined once and can be granted globally (user_roles) or within an
-- organization (memberships). Tokens carry the user's global roles plus
-- their role in the session's active organization.
CREATE TABLE organizations (
    id         uuid PRIMARY KEY,
    name       text        NOT NULL,
    slug       text        NOT NULL CHECK (slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    metadata   jsonb       NOT NULL DEFAULT '{}',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT organizations_slug_key UNIQUE (slug)
);

CREATE TABLE permissions (
    key         text PRIMARY KEY CHECK (key ~ '^[a-z0-9_.:-]{1,64}$'),
    description text        NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE roles (
    id          uuid PRIMARY KEY,
    key         text        NOT NULL CHECK (key ~ '^[a-z0-9_.:-]{1,64}$'),
    name        text        NOT NULL,
    description text        NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT roles_key_key UNIQUE (key)
);

CREATE TABLE role_permissions (
    role_id    uuid NOT NULL REFERENCES roles (id) ON DELETE CASCADE,
    permission text NOT NULL REFERENCES permissions (key) ON DELETE CASCADE ON UPDATE CASCADE,
    PRIMARY KEY (role_id, permission)
);

CREATE TABLE user_roles (
    user_id    uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    role_id    uuid        NOT NULL REFERENCES roles (id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, role_id)
);

CREATE TABLE memberships (
    org_id     uuid        NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    user_id    uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    role_id    uuid        NOT NULL REFERENCES roles (id) ON DELETE RESTRICT,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, user_id)
);
CREATE INDEX memberships_user_id_idx ON memberships (user_id);

CREATE TABLE org_invitations (
    id          uuid PRIMARY KEY,
    org_id      uuid        NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    email       citext      NOT NULL,
    role_id     uuid        NOT NULL REFERENCES roles (id) ON DELETE CASCADE,
    -- SHA-256 of the invitation token (SEC-6).
    token_hash  bytea       NOT NULL,
    invited_by  text,
    expires_at  timestamptz NOT NULL,
    accepted_at timestamptz,
    created_at  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT org_invitations_token_hash_key UNIQUE (token_hash)
);
CREATE INDEX org_invitations_org_idx ON org_invitations (org_id);

-- The organization a session is acting for (one at a time, switchable).
ALTER TABLE sessions ADD CONSTRAINT sessions_org_id_fkey
    FOREIGN KEY (org_id) REFERENCES organizations (id) ON DELETE SET NULL;
CREATE INDEX sessions_org_active_idx ON sessions (org_id) WHERE revoked_at IS NULL;

-- +goose Down
DROP INDEX sessions_org_active_idx;
ALTER TABLE sessions DROP CONSTRAINT sessions_org_id_fkey;
DROP TABLE org_invitations;
DROP TABLE memberships;
DROP TABLE user_roles;
DROP TABLE role_permissions;
DROP TABLE roles;
DROP TABLE permissions;
DROP TABLE organizations;
