-- +goose Up
-- SCIM 2.0 Groups (RFC 7644): the IdP pushes groups and their members for a
-- connection. When the connection maps groups to roles (group_roles), the
-- members' roles in its organization follow these groups. Members are
-- always users the connection manages (its domains).
CREATE TABLE scim_groups (
    id            uuid PRIMARY KEY,
    project_id    uuid        NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    connection_id uuid        NOT NULL,
    display_name  text        NOT NULL CHECK (length(display_name) BETWEEN 1 AND 256),
    external_id   text        CHECK (external_id IS NULL OR length(external_id) BETWEEN 1 AND 256),
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT scim_groups_project_id_id_key UNIQUE (project_id, id),
    CONSTRAINT scim_groups_name_key UNIQUE (connection_id, display_name),
    CONSTRAINT scim_groups_connection_fkey FOREIGN KEY (project_id, connection_id)
        REFERENCES saml_connections (project_id, id) ON DELETE CASCADE
);

CREATE TABLE scim_group_members (
    project_id uuid NOT NULL,
    group_id   uuid NOT NULL,
    user_id    uuid NOT NULL,
    PRIMARY KEY (group_id, user_id),
    CONSTRAINT scim_group_members_group_fkey FOREIGN KEY (project_id, group_id)
        REFERENCES scim_groups (project_id, id) ON DELETE CASCADE,
    CONSTRAINT scim_group_members_user_fkey FOREIGN KEY (project_id, user_id)
        REFERENCES users (project_id, id) ON DELETE CASCADE
);
CREATE INDEX scim_group_members_user_idx ON scim_group_members (user_id);

-- +goose Down
DROP TABLE scim_group_members;
DROP TABLE scim_groups;
