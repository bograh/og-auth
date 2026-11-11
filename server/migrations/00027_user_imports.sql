-- +goose Up
-- Background user imports (GAP-014, USR-7). The rows wait here, sealed
-- with the master key because they can hold password hashes, until the
-- import job has worked through them; the payload is then cleared and
-- only the counts and the per-row error report remain.
CREATE TABLE user_imports (
    id          uuid PRIMARY KEY,
    project_id  uuid        NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    status      text        NOT NULL CHECK (status IN ('queued', 'running', 'succeeded', 'failed')),
    format      text        NOT NULL CHECK (format IN ('json', 'csv')),
    total       integer     NOT NULL,
    processed   integer     NOT NULL DEFAULT 0,
    created     integer     NOT NULL DEFAULT 0,
    skipped     integer     NOT NULL DEFAULT 0,
    failed      integer     NOT NULL DEFAULT 0,
    -- At most 1,000 entries: {index, email, message}.
    errors      jsonb       NOT NULL DEFAULT '[]',
    payload     bytea,
    actor_type  text        NOT NULL,
    actor_id    text        NOT NULL,
    created_at  timestamptz NOT NULL,
    updated_at  timestamptz NOT NULL,
    finished_at timestamptz
);
CREATE INDEX user_imports_project_idx ON user_imports (project_id, created_at DESC);

-- +goose Down
DROP TABLE user_imports;
