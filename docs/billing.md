# Billing (Stripe)

In [hosted mode](saas.md), Og-Auth can sell the Pro plan through Stripe.
A workspace owner upgrades from the dashboard, pays on Stripe Checkout,
and manages the subscription (card, invoices, cancelling) in Stripe's
customer portal. The workspace's plan follows the subscription
automatically, through Stripe's webhooks.

- Only **Pro** is for sale: a flat subscription at one Stripe price.
  There is no metered or overage billing (GAP-032).
- **Enterprise** stays with the deployment's operators. Webhooks never
  change a workspace on Enterprise.
- Only a workspace's **owners** can upgrade or open billing. Admins and
  members see the plan and its status.
- Without Stripe configured, nothing changes: operators set plans, and the
  dashboard shows no billing.

## Set up Stripe

Use test mode first; the steps are the same in live mode.

1. **A product and a price.** In the Stripe dashboard, create a product
   ("Og-Auth Pro") with a **recurring** price, monthly or yearly. Copy the
   price ID (`price_...`).
2. **The customer portal.** Under *Settings → Billing → Customer portal*,
   turn on what owners may do: update payment methods, see invoices, and
   cancel. Allow cancelling *at the end of the billing period* so they
   keep Pro until then.
3. **A webhook endpoint.** Under *Developers → Webhooks*, add an endpoint
   at

   ```
   https://<your public URL>/v1/billing/stripe/webhook
   ```

   listening to these events:

   - `checkout.session.completed`
   - `customer.subscription.created`
   - `customer.subscription.updated`
   - `customer.subscription.deleted`

   Copy its signing secret (`whsec_...`).
4. **An API key.** A secret key works. A restricted key needs write access
   to *Customers*, *Checkout Sessions* and *Customer portal*.

## Configure Og-Auth

```yaml
saas:
  enabled: true
  stripe:
    secret_key: sk_live_...       # OGAUTH_SAAS_STRIPE_SECRET_KEY
    webhook_secret: whsec_...     # OGAUTH_SAAS_STRIPE_WEBHOOK_SECRET
    pro_price_id: price_...       # OGAUTH_SAAS_STRIPE_PRO_PRICE_ID
    # api_base: https://api.stripe.com
```

Billing is on when `secret_key` is set; `webhook_secret` and
`pro_price_id` are then required, and so is `saas.enabled`. Keep the key
and the signing secret in the environment or a secret store, not in the
file. See [configuration.md](configuration.md#hosted-mode).

## How it works

1. An owner presses **Upgrade to Pro** under **Members & plan**. Og-Auth
   creates a Stripe customer for the workspace the first time (with
   `workspace_id` in its metadata), then a Checkout Session for the Pro
   price, and sends the browser there.
2. After paying, Stripe returns the owner to
   `/dashboard/#/workspace?billing=success`. The dashboard says the
   payment went through and checks again for a few seconds, since the
   webhook may arrive a moment later.
3. Stripe calls the webhook. Og-Auth checks the signature, records the
   event, and moves the workspace's plan, in one transaction. The new
   limits apply at once.
4. **Manage billing** opens Stripe's customer portal, which returns to the
   dashboard.

### What each event does

| Event | Effect |
|---|---|
| `checkout.session.completed` | Links the customer and subscription to the workspace named by `client_reference_id`. Ignored if that workspace already has a different Stripe customer, or is on Enterprise. |
| `customer.subscription.created`, `.updated` | Finds the workspace by customer and applies the subscription's status (below), renewal date and whether it cancels at the period's end. |
| `customer.subscription.deleted` | Back to free. |
| anything else | Acknowledged and ignored. |

| Subscription status | Plan |
|---|---|
| `active`, `trialing` | Pro |
| `past_due` | Pro, while Stripe retries the payment. The dashboard warns the owners. |
| `incomplete` | Unchanged; the first payment is still being confirmed. |
| `canceled`, `unpaid`, `incomplete_expired`, `paused` | Free |

- **Cancelling** in the portal (at the period's end) keeps Pro until the
  renewal date the dashboard shows; then Stripe sends
  `customer.subscription.deleted` and the workspace returns to free.
- **Downgrading deletes nothing.** Limits only stop new projects, members
  and users, exactly as when an operator lowers a plan. A workspace with
  five projects on free keeps all five, and can't add a sixth.
- **Order and repeats.** Each event ID is applied once; Stripe's retries
  and duplicates do nothing. An event older than the last one applied to a
  workspace is ignored, so a late delivery can't undo a newer change. An
  event about an earlier subscription that has ended doesn't affect the
  current one.
- **Enterprise** workspaces are never changed by webhooks, even if they
  once had a subscription. An operator moving a workspace off Enterprise
  hands it back to its subscription's next event.
- Events for customers Og-Auth doesn't know are acknowledged and ignored.

Handled event IDs are kept for 30 days, then pruned by the maintenance
job. Stripe stops retrying after three days.

### Security

- The webhook needs no session or CSRF token: the `Stripe-Signature`
  header authenticates it. Og-Auth computes HMAC-SHA256 over the
  timestamp and the raw body with the signing secret, compares in constant
  time, and refuses signatures more than 5 minutes old (`400
  invalid_signature`). Any of several `v1` signatures may match, so you
  can roll the secret in Stripe.
- Og-Auth never logs the secret key, the signing secret, webhook payloads
  or anything about cards; card details never reach it at all.
- Plan changes are audited (instance-level) as
  `workspace.subscription_changed` and `workspace.checkout_completed`,
  with the old and new plan and the status, and starting Checkout or
  opening the portal as `workspace.checkout_started` and
  `workspace.billing_portal_opened`.

## API

| Endpoint | Who | Does |
|---|---|---|
| `GET /v1/admin/workspace` | members | Includes `billing`: `enabled`, `status`, `current_period_end`, `cancel_at_period_end`, and whether the caller `can_upgrade` or `can_manage` |
| `POST /v1/admin/workspace/billing/checkout` | owners, on free | `{url}` of a Checkout page. `409 already_subscribed` on a paid plan. |
| `POST /v1/admin/workspace/billing/portal` | owners | `{url}` of the customer portal. `409 no_billing_account` before the first upgrade. |
| `POST /v1/billing/stripe/webhook` | Stripe | The webhook endpoint |

Without billing configured, the last three answer `404 billing_disabled`.
If Stripe can't be reached, checkout and the portal answer `502
billing_unavailable`.

## Test it locally with the Stripe CLI

```sh
stripe login
# Forward test-mode events to your local server; it prints a whsec_ secret.
stripe listen --forward-to localhost:8080/v1/billing/stripe/webhook \
  --events checkout.session.completed,customer.subscription.created,customer.subscription.updated,customer.subscription.deleted
```

Run Og-Auth with `OGAUTH_SAAS_STRIPE_WEBHOOK_SECRET` set to the secret
`stripe listen` printed, a test-mode `sk_test_...` key and a test price.
Then upgrade from the dashboard and pay with the card `4242 4242 4242
4242` (any future date, any CVC). To see the other states:

- `past_due` needs a failed renewal. Make `4000 0000 0000 0341` (it
  attaches, then declines) the default card in the portal and wait for the
  renewal, or pick a daily test price. Stripe's test clocks only work for
  customers created on a clock, which Og-Auth doesn't do. The end-to-end
  tests (`server/internal/e2e/billing_test.go`) drive every state with
  signed events.
- Cancel in the portal (at the period's end, then immediately) to see the
  renewal note and the return to free.
- `stripe events resend evt_...` redelivers an event; nothing changes the
  second time.

`stripe trigger customer.subscription.updated` sends events about a new
test customer that no workspace owns, so Og-Auth ignores them; use the
dashboard flow instead.
