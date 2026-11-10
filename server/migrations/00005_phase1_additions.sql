-- +goose Up
-- Operator role for the admin dashboard and Admin API (DASH-1). Only 'owner'
-- exists in the MVP; 'admin', 'support' and 'viewer' arrive with DASH-11.
ALTER TABLE users ADD COLUMN admin_role text CHECK (admin_role IN ('owner', 'admin', 'support', 'viewer'));

-- Admin search by email prefix (USR-3) without scanning.
CREATE INDEX users_email_prefix_idx ON users (lower(email::text) text_pattern_ops);
-- Building the revocation snapshot (§6.4).
CREATE INDEX users_tokens_valid_after_idx ON users (tokens_valid_after) WHERE tokens_valid_after IS NOT NULL;

-- Where emailed links (verify email, reset password) send the user. The SDK
-- picks the action up from the query string on that page.
ALTER TABLE apps ADD COLUMN app_url text;

-- +goose Down
ALTER TABLE apps DROP COLUMN app_url;
DROP INDEX users_tokens_valid_after_idx;
DROP INDEX users_email_prefix_idx;
ALTER TABLE users DROP COLUMN admin_role;
