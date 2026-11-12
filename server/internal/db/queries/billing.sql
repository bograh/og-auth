-- name: SetWorkspaceStripeCustomer :one
-- Links a workspace to the Stripe customer created for it, unless another
-- request linked one first.
UPDATE workspaces SET stripe_customer_id = @customer_id, updated_at = @now
WHERE id = @id AND stripe_customer_id IS NULL
RETURNING *;

-- name: GetWorkspaceByStripeCustomerForUpdate :one
SELECT * FROM workspaces WHERE stripe_customer_id = @customer_id FOR UPDATE;

-- name: LinkWorkspaceCheckout :one
UPDATE workspaces
SET stripe_customer_id = @customer_id,
    stripe_subscription_id = coalesce(sqlc.narg(subscription_id)::text, stripe_subscription_id), updated_at = @now
WHERE id = @id
RETURNING *;

-- name: SetWorkspaceSubscription :one
UPDATE workspaces
SET plan = @plan, stripe_subscription_id = @subscription_id, subscription_status = @status,
    current_period_end = @current_period_end, cancel_at_period_end = @cancel_at_period_end,
    subscription_event_at = @event_at, updated_at = @now
WHERE id = @id
RETURNING *;

-- name: RecordStripeEvent :execrows
-- Zero rows means the event was handled before.
INSERT INTO stripe_events (id, type, received_at) VALUES (@id, @type, @now)
ON CONFLICT (id) DO NOTHING;

-- name: DeleteOldStripeEvents :execrows
DELETE FROM stripe_events WHERE received_at < @before;
