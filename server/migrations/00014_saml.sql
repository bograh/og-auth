-- +goose Up
-- SAML 2.0 service provider (AUTH-14): enterprise customers sign their
-- people in through their own identity provider (Okta, Entra ID, ...).
--
-- A connection trusts one IdP for the email domains listed in
-- saml_connection_domains. The IdP is only believed about addresses in
-- those domains, so a customer's IdP can never sign in as someone else's
-- user. Optionally, everyone arriving through it joins an organization.
CREATE TABLE saml_connections (
    id               uuid PRIMARY KEY,
    project_id       uuid        NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    name             text        NOT NULL,
    idp_entity_id    text        NOT NULL,
    idp_sso_url      text        NOT NULL,
    -- PEM certificates the IdP signs with; more than one during rotation.
    idp_certificates text[]      NOT NULL,
    -- Attribute holding the email; NULL means the NameID is the email.
    email_attribute  text,
    org_id           uuid,
    default_role_id  uuid,
    enabled          boolean     NOT NULL DEFAULT true,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT saml_connections_project_id_id_key UNIQUE (project_id, id),
    CONSTRAINT saml_connections_org_fkey FOREIGN KEY (project_id, org_id)
        REFERENCES organizations (project_id, id) ON DELETE SET NULL (org_id),
    CONSTRAINT saml_connections_role_fkey FOREIGN KEY (project_id, default_role_id)
        REFERENCES roles (project_id, id) ON DELETE SET NULL (default_role_id)
);
CREATE INDEX saml_connections_project_idx ON saml_connections (project_id);

-- One connection per domain per project: routing by email must be
-- unambiguous.
CREATE TABLE saml_connection_domains (
    project_id    uuid NOT NULL,
    domain        text NOT NULL CHECK (domain = lower(domain) AND domain ~ '^[a-z0-9.-]+\.[a-z]{2,}$'),
    connection_id uuid NOT NULL,
    PRIMARY KEY (project_id, domain),
    CONSTRAINT saml_connection_domains_connection_fkey FOREIGN KEY (project_id, connection_id)
        REFERENCES saml_connections (project_id, id) ON DELETE CASCADE
);

-- +goose Down
DROP TABLE saml_connection_domains;
DROP TABLE saml_connections;
