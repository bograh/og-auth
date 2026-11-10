-- +goose Up
CREATE TABLE oauth_providers (
    id                      uuid PRIMARY KEY,
    -- 'google', 'github', ... or 'oidc' for bring-your-own IdPs (P1).
    type                    text        NOT NULL,
    client_id               text        NOT NULL,
    -- Envelope-encrypted (SEC-12).
    client_secret_encrypted bytea       NOT NULL,
    scopes                  text[]      NOT NULL DEFAULT '{}',
    enabled                 boolean     NOT NULL DEFAULT false,
    created_at              timestamptz NOT NULL DEFAULT now(),
    updated_at              timestamptz NOT NULL DEFAULT now()
);
-- One configuration per built-in provider; generic OIDC may have several.
CREATE UNIQUE INDEX oauth_providers_builtin_type_key ON oauth_providers (type) WHERE type <> 'oidc';

CREATE TABLE api_keys (
    id           uuid PRIMARY KEY,
    name         text        NOT NULL,
    -- Non-secret lookup handle shown in the dashboard.
    prefix       text        NOT NULL,
    -- SHA-256 of the key secret; shown once at creation, never stored (M2M-1).
    key_hash     bytea       NOT NULL,
    scopes       text[]      NOT NULL DEFAULT '{}',
    expires_at   timestamptz,
    last_used_at timestamptz,
    revoked_at   timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT api_keys_prefix_key UNIQUE (prefix)
);

CREATE TABLE signing_keys (
    -- RFC 7638 JWK thumbprint.
    kid                   text PRIMARY KEY,
    alg                   text        NOT NULL CHECK (alg IN ('EdDSA', 'ES256')),
    -- PKCS#8 private key, envelope-encrypted (SEC-12).
    private_key_encrypted bytea       NOT NULL,
    public_jwk            jsonb       NOT NULL,
    -- next: published in JWKS, not yet signing. active: signing.
    -- retired: no longer signing, still published until its tokens expire.
    -- revoked: compromised; removed from JWKS immediately.
    status                text        NOT NULL CHECK (status IN ('next', 'active', 'retired', 'revoked')),
    created_at            timestamptz NOT NULL DEFAULT now(),
    activated_at          timestamptz,
    retired_at            timestamptz,
    revoked_at            timestamptz
);
-- At most one signing key and one successor at any time.
CREATE UNIQUE INDEX signing_keys_one_active_key ON signing_keys ((true)) WHERE status = 'active';
CREATE UNIQUE INDEX signing_keys_one_next_key ON signing_keys ((true)) WHERE status = 'next';

-- +goose Down
DROP TABLE signing_keys;
DROP TABLE api_keys;
DROP TABLE oauth_providers;
