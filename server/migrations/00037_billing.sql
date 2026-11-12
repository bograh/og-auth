-- +goose Up
-- Billing for hosted mode: a workspace buys the Pro plan through Stripe,
-- and its plan follows the subscription (docs/billing.md). Enterprise stays
-- operator-managed.
ALTER TABLE workspaces
    ADD COLUMN stripe_customer_id     text,
    ADD COLUMN stripe_subscription_id text,
    -- Stripe's subscription status: active, trialing, past_due, canceled...
    ADD COLUMN subscription_status    text,
    ADD COLUMN current_period_end     timestamptz,
    ADD COLUMN cancel_at_period_end   boolean NOT NULL DEFAULT false,
    -- When the newest subscription event we applied was created, so a late
    -- delivery of an older one can't undo it.
    ADD COLUMN subscription_event_at  timestamptz,
    ADD CONSTRAINT workspaces_stripe_customer_key UNIQUE (stripe_customer_id);

-- Webhook events already handled, recorded in the transaction that applies
-- them, so a redelivery does nothing. Pruned by the maintenance job.
CREATE TABLE stripe_events (
    id          text PRIMARY KEY,
    type        text        NOT NULL,
    received_at timestamptz NOT NULL
);
CREATE INDEX stripe_events_received_idx ON stripe_events (received_at);

-- +goose Down
DROP TABLE stripe_events;
ALTER TABLE workspaces
    DROP CONSTRAINT workspaces_stripe_customer_key,
    DROP COLUMN subscription_event_at,
    DROP COLUMN cancel_at_period_end,
    DROP COLUMN current_period_end,
    DROP COLUMN subscription_status,
    DROP COLUMN stripe_subscription_id,
    DROP COLUMN stripe_customer_id;
