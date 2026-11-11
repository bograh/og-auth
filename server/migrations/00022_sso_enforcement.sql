-- +goose Up
-- SSO enforcement and group mapping (AUTH-14).
--
-- enforce: people in the connection's domains must sign in through it;
-- passwords, magic links, codes, social sign-in and passkeys are refused.
--
-- groups_attribute and group_roles: on each sign-in the user's role in the
-- connection's organization follows their IdP groups. group_roles is an
-- ordered list of {"group", "role"} (a role key); the first group the user
-- is in wins, then default_role_id, else they leave the organization.
ALTER TABLE saml_connections
    ADD COLUMN enforce boolean NOT NULL DEFAULT false,
    ADD COLUMN groups_attribute text,
    ADD COLUMN group_roles jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(group_roles) = 'array');

-- +goose Down
ALTER TABLE saml_connections DROP COLUMN group_roles, DROP COLUMN groups_attribute, DROP COLUMN enforce;
