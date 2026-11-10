-- +goose Up
-- Append-only audit log (AUD-1, AUD-2), range-partitioned by month so that
-- retention (AUD-3) is a cheap DROP of old partitions.
CREATE TABLE audit_events (
    id          uuid        NOT NULL,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    actor_type  text        NOT NULL CHECK (actor_type IN ('user', 'admin', 'api_key', 'system', 'anonymous')),
    actor_id    text,
    action      text        NOT NULL,
    target_type text,
    target_id   text,
    ip          inet,
    user_agent  text,
    request_id  text,
    result      text        NOT NULL CHECK (result IN ('success', 'failure', 'denied')),
    -- Structured context. Must never contain secrets or tokens.
    details     jsonb       NOT NULL DEFAULT '{}',
    PRIMARY KEY (id, occurred_at)
) PARTITION BY RANGE (occurred_at);

CREATE INDEX audit_events_occurred_at_idx ON audit_events (occurred_at DESC);
CREATE INDEX audit_events_actor_idx ON audit_events (actor_id, occurred_at DESC);
CREATE INDEX audit_events_target_idx ON audit_events (target_type, target_id, occurred_at DESC);
CREATE INDEX audit_events_action_idx ON audit_events (action, occurred_at DESC);

-- Safety net: an insert never fails because a monthly partition is missing.
CREATE TABLE audit_events_default PARTITION OF audit_events DEFAULT;

-- Creates the partition covering the month that contains `month`, if absent.
-- Called here for the near future and by a scheduled job from then on.
-- +goose StatementBegin
CREATE FUNCTION audit_events_ensure_partition(month date) RETURNS void
    LANGUAGE plpgsql AS
$$
DECLARE
    start_date date := date_trunc('month', month)::date;
    end_date   date := (date_trunc('month', month) + interval '1 month')::date;
    part_name  text := 'audit_events_' || to_char(start_date, 'YYYY_MM');
BEGIN
    EXECUTE format(
        'CREATE TABLE IF NOT EXISTS %I PARTITION OF audit_events FOR VALUES FROM (%L) TO (%L)',
        part_name, start_date, end_date);
END;
$$;
-- +goose StatementEnd

SELECT audit_events_ensure_partition((date_trunc('month', now()) + make_interval(months => m))::date)
FROM generate_series(0, 3) AS m;

-- Immutability (§9.5.3): rows cannot be changed or removed individually.
-- Retention drops whole partitions, which row triggers do not block.
-- +goose StatementBegin
CREATE FUNCTION audit_events_reject_mutation() RETURNS trigger
    LANGUAGE plpgsql AS
$$
BEGIN
    RAISE EXCEPTION 'audit_events is append-only'
        USING ERRCODE = 'insufficient_privilege';
END;
$$;
-- +goose StatementEnd

CREATE TRIGGER audit_events_append_only
    BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION audit_events_reject_mutation();

-- +goose Down
DROP TABLE audit_events;
DROP FUNCTION audit_events_reject_mutation();
DROP FUNCTION audit_events_ensure_partition(date);
