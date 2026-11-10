-- +goose Up
-- Emergency kill switch (REV-4): every access token issued before
-- valid_after is invalid, everywhere. SDKs receive the latest epoch in the
-- revocation snapshot and stream.
CREATE TABLE revocation_epochs (
    id          bigserial PRIMARY KEY,
    valid_after timestamptz NOT NULL,
    reason      text        NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE revocation_epochs;
