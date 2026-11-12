-- +goose Up
-- Hosted (SaaS) mode: developers sign up on the dashboard and get a
-- workspace. A workspace owns projects, each made of a production and a
-- development environment (two projects, linked), and has members with a
-- role and a plan that limits what it can use.
--
-- Projects without a workspace belong to the deployment itself, as before.
CREATE TABLE workspaces (
    id         uuid PRIMARY KEY,
    slug       text        NOT NULL CHECK (slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    name       text        NOT NULL,
    plan       text        NOT NULL DEFAULT 'free' CHECK (plan IN ('free', 'pro', 'enterprise')),
    created_by uuid REFERENCES users (id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    CONSTRAINT workspaces_slug_key UNIQUE (slug)
);

-- Members are users of the default project (where dashboard accounts live).
CREATE TABLE workspace_members (
    workspace_id uuid        NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    user_id      uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    role         text        NOT NULL CHECK (role IN ('owner', 'admin', 'member')),
    created_at   timestamptz NOT NULL,
    PRIMARY KEY (workspace_id, user_id)
);
CREATE INDEX workspace_members_user_idx ON workspace_members (user_id);

CREATE TABLE workspace_invites (
    id           uuid PRIMARY KEY,
    workspace_id uuid        NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    email        text        NOT NULL,
    role         text        NOT NULL CHECK (role IN ('admin', 'member')),
    token_hash   bytea       NOT NULL,
    invited_by   uuid REFERENCES users (id) ON DELETE SET NULL,
    created_at   timestamptz NOT NULL,
    expires_at   timestamptz NOT NULL,
    accepted_at  timestamptz,
    CONSTRAINT workspace_invites_token_key UNIQUE (token_hash)
);
CREATE INDEX workspace_invites_workspace_idx ON workspace_invites (workspace_id) WHERE accepted_at IS NULL;

-- A development environment points at its production project and goes
-- with it.
ALTER TABLE projects
    ADD COLUMN workspace_id  uuid REFERENCES workspaces (id) ON DELETE CASCADE,
    ADD COLUMN environment   text NOT NULL DEFAULT 'production' CHECK (environment IN ('production', 'development')),
    ADD COLUMN production_id uuid REFERENCES projects (id) ON DELETE CASCADE,
    ADD CONSTRAINT projects_environment_link CHECK ((environment = 'development') = (production_id IS NOT NULL));
CREATE INDEX projects_workspace_idx ON projects (workspace_id) WHERE workspace_id IS NOT NULL;
CREATE UNIQUE INDEX projects_one_development_key ON projects (production_id) WHERE production_id IS NOT NULL;

-- +goose Down
DROP INDEX projects_one_development_key;
DROP INDEX projects_workspace_idx;
ALTER TABLE projects
    DROP CONSTRAINT projects_environment_link,
    DROP COLUMN production_id,
    DROP COLUMN environment,
    DROP COLUMN workspace_id;
DROP TABLE workspace_invites;
DROP TABLE workspace_members;
DROP TABLE workspaces;
