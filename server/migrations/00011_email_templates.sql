-- +goose Up
-- Email template overrides edited in the dashboard (DASH-8). A NULL part
-- falls back to the file override or the built-in template.
CREATE TABLE email_templates (
    kind       text PRIMARY KEY,
    subject    text,
    text_body  text,
    html_body  text,
    updated_by text,
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE email_templates;
