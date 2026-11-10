-- +goose Up
-- Concurrent session limits (SES-10): at most max_sessions live sessions per
-- user in this app. At the limit, a new sign-in either signs out the oldest
-- session (evict_oldest) or is refused (deny). NULL means no limit.
-- Support (impersonation) sessions never count and are never evicted.
ALTER TABLE apps
    ADD COLUMN max_sessions integer CHECK (max_sessions BETWEEN 1 AND 1000),
    ADD COLUMN session_limit_policy text NOT NULL DEFAULT 'evict_oldest'
        CHECK (session_limit_policy IN ('evict_oldest', 'deny'));

-- +goose Down
ALTER TABLE apps DROP COLUMN session_limit_policy, DROP COLUMN max_sessions;
