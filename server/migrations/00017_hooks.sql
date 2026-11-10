-- +goose Up
-- Synchronous hooks (EVT-5): Og-Auth asks the customer's server before a
-- sign-up (pre_sign_up: allow or refuse, optionally adding public metadata)
-- and before issuing a token (pre_token: custom claims, SES-9). Requests are
-- signed like webhooks. fail_open decides what happens when the hook times
-- out or errors: carry on without it, or refuse.
CREATE TABLE project_hooks (
    project_id       uuid        NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    kind             text        NOT NULL CHECK (kind IN ('pre_sign_up', 'pre_token')),
    url              text        NOT NULL,
    secret_encrypted bytea       NOT NULL,
    timeout_ms       integer     NOT NULL DEFAULT 2000 CHECK (timeout_ms BETWEEN 100 AND 5000),
    fail_open        boolean     NOT NULL DEFAULT false,
    enabled          boolean     NOT NULL DEFAULT true,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, kind)
);

-- +goose Down
DROP TABLE project_hooks;
