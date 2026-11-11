-- +goose Up
-- Relying-party options (GAP-025): pairwise subject identifiers, the
-- addresses RP-initiated logout may return to, and back-channel logout.
ALTER TABLE apps ADD COLUMN subject_type text NOT NULL DEFAULT 'public' CHECK (subject_type IN ('public', 'pairwise'));
ALTER TABLE apps ADD COLUMN post_logout_redirect_uris text[] NOT NULL DEFAULT '{}';
ALTER TABLE apps ADD COLUMN backchannel_logout_uri text;
-- Back-channel logout: a revoked delegated session is announced to its
-- relying party once (or given up on after a few attempts).
ALTER TABLE sessions ADD COLUMN logout_notified_at timestamptz;
ALTER TABLE sessions ADD COLUMN logout_attempts integer NOT NULL DEFAULT 0;
CREATE INDEX sessions_logout_pending_idx ON sessions (revoked_at)
    WHERE scopes IS NOT NULL AND revoked_at IS NOT NULL AND logout_notified_at IS NULL;

-- +goose Down
DROP INDEX sessions_logout_pending_idx;
ALTER TABLE sessions DROP COLUMN logout_attempts;
ALTER TABLE sessions DROP COLUMN logout_notified_at;
ALTER TABLE apps DROP COLUMN backchannel_logout_uri;
ALTER TABLE apps DROP COLUMN post_logout_redirect_uris;
ALTER TABLE apps DROP COLUMN subject_type;
