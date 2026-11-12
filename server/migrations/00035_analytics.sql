-- +goose Up
-- Analytics (DASH-10, GAP-028) kept apart from the audit log, so charts
-- don't follow its retention: counted events, and the days each user was
-- active (for retention cohorts). Neither holds anything identifying
-- beyond the user ID, and both are pruned after 400 days.
CREATE TABLE analytics_events (
    project_id uuid        NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    app_id     uuid,
    kind       text        NOT NULL CHECK (kind IN ('sign_up', 'sign_in', 'sign_in_failed')),
    at         timestamptz NOT NULL
);
CREATE INDEX analytics_events_project_at ON analytics_events (project_id, at);

CREATE TABLE user_active_days (
    project_id uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    user_id    uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    day        date NOT NULL,
    PRIMARY KEY (user_id, day)
);
CREATE INDEX user_active_days_project ON user_active_days (project_id, day);

-- Carry over what the audit log still holds, so charts don't start empty.
INSERT INTO analytics_events (project_id, app_id, kind, at)
SELECT project_id, NULL, 'sign_up', created_at FROM users
WHERE created_at > now() - interval '400 days';
INSERT INTO analytics_events (project_id, app_id, kind, at)
SELECT project_id,
       CASE WHEN details->>'app_id' ~ '^[0-9a-f-]{36}$' THEN (details->>'app_id')::uuid END,
       CASE WHEN action = 'session.created' THEN 'sign_in' ELSE 'sign_in_failed' END,
       occurred_at
FROM audit_events
WHERE project_id IS NOT NULL AND occurred_at > now() - interval '400 days'
  AND (action = 'session.created' OR (action LIKE 'signin.%' AND result = 'failure'));
INSERT INTO user_active_days (project_id, user_id, day)
SELECT a.project_id, u.id, (a.occurred_at AT TIME ZONE 'UTC')::date
FROM audit_events a JOIN users u ON u.id::text = a.actor_id AND u.project_id = a.project_id
WHERE a.action = 'session.created' AND a.occurred_at > now() - interval '400 days'
ON CONFLICT DO NOTHING;

-- +goose Down
DROP TABLE user_active_days;
DROP TABLE analytics_events;
