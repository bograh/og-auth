-- +goose Up
-- Streaming the audit log to a SIEM (AUD-4): JSON lines over HTTP, or
-- objects in S3-compatible storage. Delivery is at least once: a job sends
-- the events after the cursor, then moves the cursor. Events are exported
-- once they are 30 seconds old, so concurrent inserts cannot be skipped.
CREATE TABLE audit_sinks (
    id                 uuid PRIMARY KEY,
    project_id         uuid        NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    name               text        NOT NULL,
    kind               text        NOT NULL CHECK (kind IN ('http', 's3')),
    -- http: {"url"}; s3: {"endpoint", "region", "bucket", "prefix", "access_key_id"}
    config             jsonb       NOT NULL,
    -- http: the HMAC signing secret; s3: the secret access key.
    secret_encrypted   bytea       NOT NULL,
    enabled            boolean     NOT NULL DEFAULT true,
    cursor_occurred_at timestamptz,
    cursor_id          uuid,
    last_success_at    timestamptz,
    last_error         text,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_sinks_project_idx ON audit_sinks (project_id);

-- +goose Down
DROP TABLE audit_sinks;
