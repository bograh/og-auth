-- +goose Up
CREATE TABLE apps (
    id                 uuid PRIMARY KEY,
    name               text        NOT NULL,
    type               text        NOT NULL CHECK (type IN ('spa', 'web', 'native', 'm2m')),
    -- Exact-match only; no wildcards (SEC-9).
    redirect_uris      text[]      NOT NULL DEFAULT '{}',
    allowed_origins    text[]      NOT NULL DEFAULT '{}',
    -- Per-app overrides of token/session lifetimes (SES-4).
    token_settings     jsonb       NOT NULL DEFAULT '{}',
    client_secret_hash bytea,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE sessions (
    id              uuid PRIMARY KEY,
    user_id         uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    app_id          uuid        NOT NULL REFERENCES apps (id) ON DELETE CASCADE,
    -- Organizations arrive in P1; the foreign key is added with that table.
    org_id          uuid,
    amr             text[]      NOT NULL DEFAULT '{}',
    ip              inet,
    user_agent      text,
    device_label    text,
    geo             jsonb,
    created_at      timestamptz NOT NULL DEFAULT now(),
    last_active_at  timestamptz NOT NULL DEFAULT now(),
    -- Absolute lifetime (default 90 days) and sliding idle timeout (default 14 days).
    expires_at      timestamptz NOT NULL,
    idle_expires_at timestamptz NOT NULL,
    revoked_at      timestamptz,
    revoked_reason  text
        CHECK (revoked_reason IN ('user_logout', 'admin', 'password_change', 'token_reuse', 'expired', 'policy')),
    CONSTRAINT sessions_revocation_consistent CHECK ((revoked_at IS NULL) = (revoked_reason IS NULL))
);

-- Active sessions per user: session lists and "revoke all".
CREATE INDEX sessions_user_active_idx ON sessions (user_id, last_active_at DESC) WHERE revoked_at IS NULL;
-- Expiry sweeps.
CREATE INDEX sessions_expiry_active_idx ON sessions (expires_at) WHERE revoked_at IS NULL;
-- Rebuilding the revocation snapshot from PostgreSQL when Redis is lost (§6.6).
CREATE INDEX sessions_revoked_at_idx ON sessions (revoked_at) WHERE revoked_at IS NOT NULL;
CREATE INDEX sessions_app_id_idx ON sessions (app_id);

CREATE TABLE refresh_tokens (
    id         uuid PRIMARY KEY,
    session_id uuid        NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    -- Every token produced by rotation within a session shares a family.
    family_id  uuid        NOT NULL,
    -- SHA-256 of the token secret; the token itself is never stored (SEC-6).
    token_hash bytea       NOT NULL,
    parent_id  uuid REFERENCES refresh_tokens (id) ON DELETE SET NULL,
    -- Set when the token is exchanged; presenting it again is reuse (SES-3).
    rotated_at timestamptz,
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT refresh_tokens_token_hash_key UNIQUE (token_hash)
);
CREATE INDEX refresh_tokens_session_id_idx ON refresh_tokens (session_id);
CREATE INDEX refresh_tokens_family_id_idx ON refresh_tokens (family_id);
CREATE INDEX refresh_tokens_parent_id_idx ON refresh_tokens (parent_id);
CREATE INDEX refresh_tokens_expires_at_idx ON refresh_tokens (expires_at);

-- +goose Down
DROP TABLE refresh_tokens;
DROP TABLE sessions;
DROP TABLE apps;
