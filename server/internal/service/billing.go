package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/og-auth/og-auth/server/internal/db/dbgen"
	"github.com/og-auth/og-auth/server/internal/stripe"
)

// Billing (hosted mode, docs/billing.md). Workspace owners buy the Pro
// plan through Stripe Checkout and manage it in Stripe's customer portal;
// the workspace's plan then follows the subscription through webhooks.
// Enterprise is set by the deployment's operators and never touched here.

const planFree, planPro, planEnterprise = "free", "pro", "enterprise"

var (
	errBillingOff         = newError(http.StatusNotFound, "billing_disabled", "This deployment doesn't sell plans.")
	errBillingOwner       = newError(http.StatusForbidden, "workspace_role", "Only the workspace's owners can manage billing.")
	errAlreadySubscribed  = newError(http.StatusConflict, "already_subscribed", "This workspace already has a paid plan. Manage it from billing.")
	errNoBillingAccount   = newError(http.StatusConflict, "no_billing_account", "This workspace hasn't subscribed to a plan yet.")
	errBillingUnavailable = newError(http.StatusBadGateway, "billing_unavailable", "Billing is unavailable right now. Try again shortly.")
	errBadStripeSignature = newError(http.StatusBadRequest, "invalid_signature", "The webhook signature is missing, wrong or too old.")
	errBadStripeEvent     = newError(http.StatusBadRequest, "invalid_request", "The webhook payload is not a Stripe event.")
)

// stripeActor is who webhook-driven changes are audited as.
var stripeActor = Actor{Type: "system", ID: "stripe"}

// Subscription statuses that keep the Pro plan. past_due keeps it while
// Stripe retries the payment.
var liveStatuses = []string{"active", "trialing", "past_due"}

func liveSubscription(status *string) bool {
	return status != nil && slices.Contains(liveStatuses, *status)
}

// BillingEnabled reports whether workspaces can buy plans.
func (s *Service) BillingEnabled() bool { return s.stripe != nil }

// Billing is a workspace's subscription, as the dashboard shows it.
type Billing struct {
	Enabled           bool
	Status            *string
	CurrentPeriodEnd  *time.Time
	CancelAtPeriodEnd bool
	// CanUpgrade: the caller may start Checkout (an owner, on free).
	CanUpgrade bool
	// CanManage: the caller may open the customer portal (an owner, once
	// the workspace has a Stripe customer).
	CanManage bool
}

func (s *Service) billingOf(ws dbgen.Workspace, role string) Billing {
	b := Billing{Enabled: s.BillingEnabled()}
	if !b.Enabled {
		return b
	}
	b.Status, b.CurrentPeriodEnd, b.CancelAtPeriodEnd = ws.SubscriptionStatus, ws.CurrentPeriodEnd, ws.CancelAtPeriodEnd
	owner := role == WorkspaceOwner
	b.CanUpgrade = owner && ws.Plan == planFree && !liveSubscription(ws.SubscriptionStatus)
	b.CanManage = owner && ws.StripeCustomerID != nil
	return b
}

// billingWorkspace checks that billing is on and the caller owns the
// current workspace, and loads it.
func (s *Service) billingWorkspace(ctx context.Context, p *AdminPrincipal) (dbgen.Workspace, error) {
	if !s.BillingEnabled() {
		return dbgen.Workspace{}, errBillingOff
	}
	id, err := s.currentWorkspace(p)
	if err != nil {
		return dbgen.Workspace{}, err
	}
	if p.workspaceRole != WorkspaceOwner {
		return dbgen.Workspace{}, errBillingOwner
	}
	ws, err := s.q.GetWorkspace(ctx, id)
	if err != nil {
		return ws, fmt.Errorf("service: load workspace: %w", err)
	}
	return ws, nil
}

// stripeFailed logs a failed Stripe call (never the key or the payload)
// and returns what the caller sees.
func (s *Service) stripeFailed(ctx context.Context, op string, err error) error {
	if errors.Is(err, context.Canceled) {
		return err
	}
	attrs := []any{slog.String("op", op)}
	var se *stripe.Error
	if errors.As(err, &se) {
		attrs = append(attrs, slog.Int("status", se.Status), slog.String("type", se.Type), slog.String("code", se.Code))
	} else {
		attrs = append(attrs, slog.Any("err", err))
	}
	s.Logger.ErrorContext(ctx, "stripe call failed", attrs...)
	return errBillingUnavailable
}

// workspaceCustomer returns the workspace's Stripe customer, creating it
// the first time.
func (s *Service) workspaceCustomer(ctx context.Context, ws dbgen.Workspace) (string, error) {
	if ws.StripeCustomerID != nil {
		return *ws.StripeCustomerID, nil
	}
	// The idempotency key makes concurrent first upgrades share a customer.
	id, err := s.stripe.CreateCustomer(ctx, ws.Name, "", map[string]string{"workspace_id": ws.ID.String()}, "og-auth-customer-"+ws.ID.String())
	if err != nil {
		return "", s.stripeFailed(ctx, "create customer", err)
	}
	linked, err := s.q.SetWorkspaceStripeCustomer(ctx, dbgen.SetWorkspaceStripeCustomerParams{ID: ws.ID, CustomerID: &id, Now: s.now()})
	if notFound(err) {
		// Linked meanwhile (by another request or a webhook): use that one.
		cur, err := s.q.GetWorkspace(ctx, ws.ID)
		if err != nil || cur.StripeCustomerID == nil {
			return "", fmt.Errorf("service: reload workspace customer: %w", err)
		}
		return *cur.StripeCustomerID, nil
	} else if err != nil {
		return "", fmt.Errorf("service: link customer: %w", err)
	}
	return *linked.StripeCustomerID, nil
}

// StartCheckout starts a Stripe Checkout for the Pro plan and returns its
// URL. Owners only, on the free plan.
func (s *Service) StartCheckout(ctx context.Context, meta RequestMeta, p *AdminPrincipal) (string, error) {
	ws, err := s.billingWorkspace(ctx, p)
	if err != nil {
		return "", err
	}
	if ws.Plan != planFree || liveSubscription(ws.SubscriptionStatus) {
		return "", errAlreadySubscribed
	}
	customer, err := s.workspaceCustomer(ctx, ws)
	if err != nil {
		return "", err
	}
	dashboard := s.Config.Issuer() + "/dashboard/#/workspace"
	url, err := s.stripe.CreateCheckoutSession(ctx, stripe.CheckoutParams{
		Customer: customer, Price: s.Config.SaaS.Stripe.ProPriceID, ClientReferenceID: ws.ID.String(),
		SuccessURL: dashboard + "?billing=success", CancelURL: dashboard,
		Metadata: map[string]string{"workspace_id": ws.ID.String()},
	}, "")
	if err != nil {
		return "", s.stripeFailed(ctx, "create checkout session", err)
	}
	s.audit(ctx, meta, auditEntry{Actor: p.Actor, Action: "workspace.checkout_started", TargetType: "workspace", TargetID: ws.ID.String(),
		Details: map[string]any{"plan": planPro}})
	return url, nil
}

// OpenBillingPortal opens Stripe's customer portal (payment methods,
// invoices, cancelling) and returns its URL. Owners only.
func (s *Service) OpenBillingPortal(ctx context.Context, meta RequestMeta, p *AdminPrincipal) (string, error) {
	ws, err := s.billingWorkspace(ctx, p)
	if err != nil {
		return "", err
	}
	if ws.StripeCustomerID == nil {
		return "", errNoBillingAccount
	}
	url, err := s.stripe.CreatePortalSession(ctx, *ws.StripeCustomerID, s.Config.Issuer()+"/dashboard/#/workspace")
	if err != nil {
		return "", s.stripeFailed(ctx, "create portal session", err)
	}
	s.audit(ctx, meta, auditEntry{Actor: p.Actor, Action: "workspace.billing_portal_opened", TargetType: "workspace", TargetID: ws.ID.String()})
	return url, nil
}

// --- webhooks ----------------------------------------------------------------

// subscriptionChange is what a webhook did to a workspace, for the audit
// log once the transaction commits.
type subscriptionChange struct {
	workspace    uuid.UUID
	action       string
	previousPlan string
	ws           dbgen.Workspace
	// noteworthy is false for updates that change nothing we show.
	noteworthy bool
}

// HandleStripeWebhook verifies and applies a webhook delivery. The event
// is recorded in the same transaction as its effects, so a redelivery (or
// a concurrent duplicate) does nothing. Unknown event types are accepted
// and ignored. A non-nil error that isn't a *Error makes Stripe retry.
func (s *Service) HandleStripeWebhook(ctx context.Context, meta RequestMeta, payload []byte, signature string) error {
	if !s.BillingEnabled() {
		return errBillingOff
	}
	if err := stripe.VerifySignature(payload, signature, s.Config.SaaS.Stripe.WebhookSecret.Reveal(), s.Now()); err != nil {
		return errBadStripeSignature
	}
	ev, err := stripe.ParseEvent(payload)
	if err != nil {
		return errBadStripeEvent
	}
	var change *subscriptionChange
	err = s.inTx(ctx, func(t *txScope) error {
		n, err := t.q.RecordStripeEvent(ctx, dbgen.RecordStripeEventParams{ID: ev.ID, Type: ev.Type, Now: s.now()})
		if err != nil {
			return fmt.Errorf("service: record stripe event: %w", err)
		}
		if n == 0 {
			return nil // handled before
		}
		switch ev.Type {
		case "checkout.session.completed":
			change, err = s.applyCheckoutCompleted(ctx, t, ev)
		case "customer.subscription.created", "customer.subscription.updated", "customer.subscription.deleted":
			change, err = s.applySubscriptionEvent(ctx, t, ev)
		}
		return err
	})
	if err != nil {
		return err
	}
	if change == nil || !change.noteworthy {
		return nil
	}
	if change.previousPlan != change.ws.Plan {
		s.hot.quota.clear()
	}
	details := map[string]any{"plan": change.ws.Plan, "previous_plan": change.previousPlan, "cancel_at_period_end": change.ws.CancelAtPeriodEnd}
	if change.ws.SubscriptionStatus != nil {
		details["status"] = *change.ws.SubscriptionStatus
	}
	s.audit(instanceScope(ctx), meta, auditEntry{Actor: stripeActor, Action: change.action, TargetType: "workspace", TargetID: change.workspace.String(), Details: details})
	return nil
}

func decodeObject(ev stripe.Event, into any) error {
	if err := json.Unmarshal(ev.Data.Object, into); err != nil {
		return errBadStripeEvent
	}
	return nil
}

// applyCheckoutCompleted links the customer and subscription to the
// workspace Checkout was started for (client_reference_id), unless that
// workspace already has a different customer. The plan itself follows the
// subscription events.
func (s *Service) applyCheckoutCompleted(ctx context.Context, t *txScope, ev stripe.Event) (*subscriptionChange, error) {
	var cs stripe.CheckoutSession
	if err := decodeObject(ev, &cs); err != nil {
		return nil, err
	}
	id, err := uuid.Parse(cs.ClientReferenceID)
	if cs.Mode != "subscription" || cs.Customer == "" || err != nil {
		return nil, nil
	}
	ws, err := t.q.LockWorkspace(ctx, id)
	if notFound(err) {
		return nil, nil
	} else if err != nil {
		return nil, fmt.Errorf("service: load workspace: %w", err)
	}
	if ws.Plan == planEnterprise {
		return nil, nil
	}
	customer := string(cs.Customer)
	if ws.StripeCustomerID != nil && *ws.StripeCustomerID != customer {
		s.Logger.WarnContext(ctx, "stripe checkout names a workspace with another customer; ignored",
			slog.String("event_id", ev.ID), slog.String("workspace_id", ws.ID.String()))
		return nil, nil
	}
	if ws.StripeCustomerID == nil {
		// A customer belongs to one workspace.
		if _, err := t.q.GetWorkspaceByStripeCustomerForUpdate(ctx, &customer); err == nil {
			s.Logger.WarnContext(ctx, "stripe checkout's customer belongs to another workspace; ignored",
				slog.String("event_id", ev.ID), slog.String("workspace_id", ws.ID.String()))
			return nil, nil
		} else if !notFound(err) {
			return nil, err
		}
	}
	var sub *string
	if cs.Subscription != "" {
		sub = (*string)(&cs.Subscription)
	}
	linked, err := t.q.LinkWorkspaceCheckout(ctx, dbgen.LinkWorkspaceCheckoutParams{ID: ws.ID, CustomerID: &customer, SubscriptionID: sub, Now: s.now()})
	if err != nil {
		return nil, fmt.Errorf("service: link checkout: %w", err)
	}
	return &subscriptionChange{workspace: ws.ID, action: "workspace.checkout_completed", previousPlan: ws.Plan, ws: linked, noteworthy: true}, nil
}

// applySubscriptionEvent moves the customer's workspace to the plan its
// subscription pays for: Pro while it's active, trialing or past due,
// free once it's canceled, unpaid, expired or deleted.
func (s *Service) applySubscriptionEvent(ctx context.Context, t *txScope, ev stripe.Event) (*subscriptionChange, error) {
	var sub stripe.Subscription
	if err := decodeObject(ev, &sub); err != nil {
		return nil, err
	}
	if sub.Customer == "" || sub.ID == "" {
		return nil, nil
	}
	customer := string(sub.Customer)
	ws, err := t.q.GetWorkspaceByStripeCustomerForUpdate(ctx, &customer)
	if notFound(err) {
		return nil, nil // not ours (or Checkout never started here)
	} else if err != nil {
		return nil, fmt.Errorf("service: load workspace: %w", err)
	}
	if ws.Plan == planEnterprise {
		return nil, nil
	}
	at := time.Unix(ev.Created, 0).UTC()
	if ws.SubscriptionEventAt != nil && at.Before(*ws.SubscriptionEventAt) {
		return nil, nil // a late delivery of an older event
	}
	status := sub.Status
	if ev.Type == "customer.subscription.deleted" && slices.Contains(liveStatuses, status) {
		status = "canceled"
	}
	live := slices.Contains(liveStatuses, status)
	if ws.StripeSubscriptionID != nil && *ws.StripeSubscriptionID != sub.ID && !live {
		return nil, nil // an earlier subscription ending; the current one rules
	}
	plan := ws.Plan
	switch {
	case live:
		plan = planPro
	case status == "incomplete":
		// The first payment is still being confirmed: no change yet.
	default:
		plan = planFree
	}
	var periodEnd *time.Time
	if end, ok := sub.PeriodEnd(); ok {
		periodEnd = &end
	}
	updated, err := t.q.SetWorkspaceSubscription(ctx, dbgen.SetWorkspaceSubscriptionParams{
		ID: ws.ID, Plan: plan, SubscriptionID: &sub.ID, Status: &status, CurrentPeriodEnd: periodEnd,
		CancelAtPeriodEnd: sub.CancelAtPeriodEnd && live, EventAt: &at, Now: s.now(),
	})
	if err != nil {
		return nil, fmt.Errorf("service: set subscription: %w", err)
	}
	noteworthy := ws.Plan != updated.Plan || !eqPtr(ws.SubscriptionStatus, updated.SubscriptionStatus) ||
		ws.CancelAtPeriodEnd != updated.CancelAtPeriodEnd || !eqPtr(ws.StripeSubscriptionID, updated.StripeSubscriptionID)
	return &subscriptionChange{workspace: ws.ID, action: "workspace.subscription_changed", previousPlan: ws.Plan, ws: updated, noteworthy: noteworthy}, nil
}

func eqPtr[T comparable](a, b *T) bool {
	return (a == nil) == (b == nil) && (a == nil || *a == *b)
}
