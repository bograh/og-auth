package e2e

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/og-auth/og-auth/server/internal/config"
	"github.com/og-auth/og-auth/server/internal/stripe"
)

const (
	stripeKey     = "sk_test_billing"
	stripeWebhook = "whsec_test_billing"
	stripePrice   = "price_pro_monthly"
)

// fakeStripe answers the few Stripe API calls billing makes and records
// them.
type fakeStripe struct {
	srv *httptest.Server

	// prefix keeps customer IDs unique across tests sharing the database.
	prefix    string
	mu        sync.Mutex
	customers int
	calls     []stripeCall
}

type stripeCall struct {
	path, auth, idempotency string
	form                    url.Values
}

func newFakeStripe(t *testing.T) *fakeStripe {
	f := &fakeStripe{prefix: strings.ReplaceAll(uuid.NewString()[:8], "-", "")}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.mu.Lock()
		defer f.mu.Unlock()
		f.calls = append(f.calls, stripeCall{path: r.URL.Path, auth: r.Header.Get("Authorization"), idempotency: r.Header.Get("Idempotency-Key"), form: r.PostForm})
		switch r.URL.Path {
		case "/v1/customers":
			f.customers++
			fmt.Fprintf(w, `{"id":%q,"object":"customer"}`, f.customer(f.customers))
		case "/v1/checkout/sessions":
			fmt.Fprintf(w, `{"id":"cs_test","url":"https://checkout.stripe.test/c/pay/cs_test"}`)
		case "/v1/billing_portal/sessions":
			fmt.Fprintf(w, `{"id":"bps_test","url":"https://billing.stripe.test/p/session/test"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"error":{"type":"invalid_request_error","message":"Unrecognized request URL"}}`)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

// customer is the ID of the nth customer created (from 1).
func (f *fakeStripe) customer(n int) string { return fmt.Sprintf("cus_%s_%d", f.prefix, n) }

func (f *fakeStripe) last(path string) (stripeCall, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := len(f.calls) - 1; i >= 0; i-- {
		if f.calls[i].path == path {
			return f.calls[i], true
		}
	}
	return stripeCall{}, false
}

func (f *fakeStripe) count(path string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if c.path == path {
			n++
		}
	}
	return n
}

func billingOn(f *fakeStripe) func(*config.Config) {
	return func(c *config.Config) {
		c.SaaS.Enabled = true
		c.SaaS.Stripe = config.Stripe{SecretKey: stripeKey, WebhookSecret: stripeWebhook, ProPriceID: stripePrice, APIBase: f.srv.URL}
	}
}

var eventSeq int

// stripeEvent delivers a webhook event signed at `at` and returns the
// response. created is the event's creation time.
func (e *env) stripeEvent(id, typ string, created time.Time, object map[string]any, at time.Time) response {
	e.t.Helper()
	payload, err := json.Marshal(map[string]any{"id": id, "object": "event", "type": typ, "created": created.Unix(), "data": map[string]any{"object": object}})
	if err != nil {
		e.t.Fatal(err)
	}
	return e.client().do("POST", "/v1/billing/stripe/webhook", json.RawMessage(payload), noAuth(),
		withHeader("Stripe-Signature", stripe.SignatureHeader(payload, stripeWebhook, at)))
}

func nextEventID() string {
	eventSeq++
	return fmt.Sprintf("evt_%d_%d", time.Now().UnixNano(), eventSeq)
}

// subscriptionEvent delivers a customer.subscription.* event, signed now.
func (e *env) subscriptionEvent(typ, customer, sub, status string, created time.Time, cancelAtEnd bool) response {
	e.t.Helper()
	return e.stripeEvent(nextEventID(), "customer.subscription."+typ, created, map[string]any{
		"id": sub, "object": "subscription", "customer": customer, "status": status, "cancel_at_period_end": cancelAtEnd,
		"items": map[string]any{"data": []any{map[string]any{"current_period_end": created.Add(30 * 24 * time.Hour).Unix()}}},
	}, e.now())
}

// billingOwner signs up a developer with a workspace and returns them and
// the workspace's ID.
func (e *env) billingOwner(name string) (*client, string) {
	e.t.Helper()
	dev, _ := e.developer()
	ws := dev.expect(201, "POST", "/v1/me/workspaces", map[string]any{"name": name}).json(e.t)
	dev.enrollTOTP()
	return dev, ws["id"].(string)
}

func workspaceBilling(t *testing.T, c *client) (plan string, billing map[string]any) {
	t.Helper()
	u := c.expect(200, "GET", "/v1/admin/workspace", nil).json(t)
	return u["workspace"].(map[string]any)["plan"].(string), u["billing"].(map[string]any)
}

func TestBillingIsOffWithoutStripe(t *testing.T) {
	e := newEnv(t, saasOn)
	owner, _ := e.billingOwner("Plain")
	_, billing := workspaceBilling(t, owner)
	if billing["enabled"] != false || billing["can_upgrade"] != false || billing["can_manage"] != false {
		t.Fatalf("billing without Stripe: %v", billing)
	}
	if res := owner.do("POST", "/v1/admin/workspace/billing/checkout", nil); res.status != 404 || res.code(t) != "billing_disabled" {
		t.Fatalf("checkout without Stripe: %d %s", res.status, res.body)
	}
	if res := e.client().do("POST", "/v1/billing/stripe/webhook", map[string]any{"id": "evt_1"}); res.status != 404 {
		t.Fatalf("webhook without Stripe: %d", res.status)
	}
}

func TestBillingCheckoutAndPortal(t *testing.T) {
	f := newFakeStripe(t)
	e := newEnv(t, billingOn(f))
	owner, wsID := e.billingOwner("Billing Co")

	plan, billing := workspaceBilling(t, owner)
	if plan != "free" || billing["enabled"] != true || billing["can_upgrade"] != true || billing["can_manage"] != false || billing["status"] != nil {
		t.Fatalf("before upgrading: %s %v", plan, billing)
	}
	// Nothing to manage before subscribing.
	if res := owner.do("POST", "/v1/admin/workspace/billing/portal", nil); res.status != 409 || res.code(t) != "no_billing_account" {
		t.Fatalf("portal before subscribing: %d %s", res.status, res.body)
	}

	// Only owners pay: an admin can't start Checkout or open the portal.
	admin, adminEmail := e.developer()
	owner.expect(201, "POST", "/v1/admin/workspace/invites", map[string]any{"email": adminEmail, "role": "admin"})
	admin.expect(200, "POST", "/v1/me/workspace-invites/accept", map[string]any{"token": e.inviteToken(adminEmail)})
	admin.enrollTOTP()
	for _, path := range []string{"/v1/admin/workspace/billing/checkout", "/v1/admin/workspace/billing/portal"} {
		if res := admin.do("POST", path, nil); res.status != 403 || res.code(t) != "workspace_role" {
			t.Fatalf("admin %s: %d %s", path, res.status, res.body)
		}
	}
	if _, b := workspaceBilling(t, admin); b["can_upgrade"] != false || b["can_manage"] != false {
		t.Fatalf("admin's billing flags: %v", b)
	}

	got := owner.expect(200, "POST", "/v1/admin/workspace/billing/checkout", nil).json(t)
	if got["url"] != "https://checkout.stripe.test/c/pay/cs_test" {
		t.Fatalf("checkout url: %v", got)
	}
	cust, _ := f.last("/v1/customers")
	if cust.auth != "Bearer "+stripeKey || cust.idempotency == "" || cust.form.Get("metadata[workspace_id]") != wsID {
		t.Fatalf("customer request: %+v", cust)
	}
	cs, _ := f.last("/v1/checkout/sessions")
	for k, want := range map[string]string{
		"mode": "subscription", "customer": f.customer(1), "client_reference_id": wsID, "line_items[0][price]": stripePrice,
		"success_url": "http://auth.test/dashboard/#/workspace?billing=success", "cancel_url": "http://auth.test/dashboard/#/workspace",
	} {
		if cs.form.Get(k) != want {
			t.Errorf("checkout %s = %q, want %q", k, cs.form.Get(k), want)
		}
	}
	// A second attempt reuses the customer.
	owner.expect(200, "POST", "/v1/admin/workspace/billing/checkout", nil)
	if n := f.count("/v1/customers"); n != 1 {
		t.Fatalf("customers created: %d", n)
	}
	if _, b := workspaceBilling(t, owner); b["can_manage"] != true {
		t.Fatalf("owner can manage once a customer exists: %v", b)
	}
	portal := owner.expect(200, "POST", "/v1/admin/workspace/billing/portal", nil).json(t)
	if portal["url"] != "https://billing.stripe.test/p/session/test" {
		t.Fatalf("portal: %v", portal)
	}
	if pc, _ := f.last("/v1/billing_portal/sessions"); pc.form.Get("customer") != f.customer(1) || pc.form.Get("return_url") != "http://auth.test/dashboard/#/workspace" {
		t.Fatalf("portal request: %+v", pc)
	}

	// The secret key never reaches the logs.
	if strings.Contains(e.logs.String(), stripeKey) {
		t.Fatal("the Stripe secret key was logged")
	}
}

func TestBillingWebhooks(t *testing.T) {
	f := newFakeStripe(t)
	e := newEnv(t, billingOn(f))
	owner, wsID := e.billingOwner("Webhook Co")
	owner.expect(200, "POST", "/v1/admin/workspace/billing/checkout", nil)
	customer := f.customer(1)

	// Free: two projects at most.
	owner.expect(201, "POST", "/v1/admin/projects", map[string]any{"name": "Second"})
	if res := owner.do("POST", "/v1/admin/projects", map[string]any{"name": "Third"}); res.status != 403 || res.code(t) != "plan_limit" {
		t.Fatalf("third project on free: %d %s", res.status, res.body)
	}

	// Signatures: missing, wrong, stale.
	now := e.now()
	payload := []byte(`{"id":"evt_x","type":"customer.subscription.updated","created":1,"data":{"object":{}}}`)
	for name, sig := range map[string]string{
		"missing": "",
		"wrong":   stripe.SignatureHeader(payload, "whsec_wrong", now),
		"stale":   stripe.SignatureHeader(payload, stripeWebhook, now.Add(-10*time.Minute)),
	} {
		var opts []reqOpt
		if sig != "" {
			opts = append(opts, withHeader("Stripe-Signature", sig))
		}
		if res := e.client().do("POST", "/v1/billing/stripe/webhook", json.RawMessage(payload), opts...); res.status != 400 || res.code(t) != "invalid_signature" {
			t.Fatalf("%s signature: %d %s", name, res.status, res.body)
		}
	}

	// Checkout completes: the customer and subscription are linked.
	checkoutID := nextEventID()
	session := map[string]any{"id": "cs_test", "object": "checkout.session", "mode": "subscription", "client_reference_id": wsID, "customer": customer, "subscription": "sub_1"}
	if res := e.stripeEvent(checkoutID, "checkout.session.completed", now, session, now); res.status != 200 {
		t.Fatalf("checkout.session.completed: %d %s", res.status, res.body)
	}
	// Unhandled event types are acknowledged.
	if res := e.stripeEvent(nextEventID(), "invoice.paid", now, map[string]any{"id": "in_1"}, now); res.status != 200 {
		t.Fatalf("unhandled type: %d %s", res.status, res.body)
	}

	// Active: Pro, and its limits apply at once.
	t0 := now.Add(-time.Hour)
	if res := e.subscriptionEvent("created", customer, "sub_1", "active", t0, false); res.status != 200 {
		t.Fatalf("subscription created: %d %s", res.status, res.body)
	}
	plan, billing := workspaceBilling(t, owner)
	if plan != "pro" || billing["status"] != "active" || billing["current_period_end"] == nil || billing["can_upgrade"] != false || billing["can_manage"] != true {
		t.Fatalf("after subscribing: %s %v", plan, billing)
	}
	owner.expect(201, "POST", "/v1/admin/projects", map[string]any{"name": "Third"})
	if res := owner.do("POST", "/v1/admin/workspace/billing/checkout", nil); res.status != 409 || res.code(t) != "already_subscribed" {
		t.Fatalf("checkout while on Pro: %d %s", res.status, res.body)
	}

	// A late delivery of an older event changes nothing.
	e.subscriptionEvent("updated", customer, "sub_1", "incomplete", t0.Add(-time.Minute), false)
	if plan, b := workspaceBilling(t, owner); plan != "pro" || b["status"] != "active" {
		t.Fatalf("after a stale event: %s %v", plan, b)
	}

	// Past due: still Pro while Stripe retries.
	e.subscriptionEvent("updated", customer, "sub_1", "past_due", t0.Add(time.Minute), false)
	if plan, b := workspaceBilling(t, owner); plan != "pro" || b["status"] != "past_due" {
		t.Fatalf("past due: %s %v", plan, b)
	}

	// Cancelling at the period's end keeps Pro until then.
	e.subscriptionEvent("updated", customer, "sub_1", "active", t0.Add(2*time.Minute), true)
	if plan, b := workspaceBilling(t, owner); plan != "pro" || b["cancel_at_period_end"] != true {
		t.Fatalf("cancelling: %s %v", plan, b)
	}

	// Replaying an event (same ID) does nothing, even signed afresh.
	replayID := nextEventID()
	canceled := map[string]any{"id": "sub_1", "object": "subscription", "customer": customer, "status": "canceled"}
	if res := e.stripeEvent(replayID, "customer.subscription.updated", t0.Add(3*time.Minute), canceled, e.now()); res.status != 200 {
		t.Fatalf("canceled: %d %s", res.status, res.body)
	}
	if plan, b := workspaceBilling(t, owner); plan != "free" || b["status"] != "canceled" || b["can_upgrade"] != true || b["cancel_at_period_end"] != false {
		t.Fatalf("canceled: %s %v", plan, b)
	}
	// Downgrading deletes nothing: three projects stay, a fourth is refused.
	if projects := owner.expect(200, "GET", "/v1/admin/projects", nil).json(t)["data"].([]any); len(projects) != 6 {
		t.Fatalf("projects after downgrading: %d environments", len(projects))
	}
	if res := owner.do("POST", "/v1/admin/projects", map[string]any{"name": "Fourth"}); res.status != 403 || res.code(t) != "plan_limit" {
		t.Fatalf("fourth project on free: %d %s", res.status, res.body)
	}

	// Resubscribe (a new subscription), then replay the old cancellation.
	e.subscriptionEvent("created", customer, "sub_2", "active", t0.Add(4*time.Minute), false)
	if plan, _ := workspaceBilling(t, owner); plan != "pro" {
		t.Fatalf("resubscribed: %s", plan)
	}
	if res := e.stripeEvent(replayID, "customer.subscription.updated", t0.Add(5*time.Minute), canceled, e.now()); res.status != 200 {
		t.Fatalf("replay: %d %s", res.status, res.body)
	}
	// And the old subscription's late deletion doesn't end the new one.
	e.subscriptionEvent("deleted", customer, "sub_1", "canceled", t0.Add(6*time.Minute), false)
	if plan, b := workspaceBilling(t, owner); plan != "pro" || b["status"] != "active" {
		t.Fatalf("after replay and the old subscription's deletion: %s %v", plan, b)
	}

	// Deleted: back to free.
	e.subscriptionEvent("deleted", customer, "sub_2", "canceled", t0.Add(7*time.Minute), false)
	if plan, _ := workspaceBilling(t, owner); plan != "free" {
		t.Fatalf("deleted: %s", plan)
	}

	// Every change is audited, without Stripe IDs or payloads.
	op := e.operator()
	audit := string(op.expect(200, "GET", "/v1/admin/audit-events?instance=true&action=workspace.subscription_changed", nil).body)
	if !strings.Contains(audit, `"previous_plan"`) || strings.Contains(audit, customer) || strings.Contains(audit, "sub_1") {
		t.Fatalf("audit: %s", audit)
	}
	if strings.Contains(e.logs.String(), stripeWebhook) || strings.Contains(e.logs.String(), `"client_reference_id"`) {
		t.Fatal("the webhook secret or a payload was logged")
	}
}

func TestBillingWebhooksLeaveOthersAlone(t *testing.T) {
	f := newFakeStripe(t)
	e := newEnv(t, billingOn(f))
	now := e.now()

	// Enterprise is the operators' to set; webhooks never change it.
	big, bigID := e.billingOwner("Big Co")
	big.expect(200, "POST", "/v1/admin/workspace/billing/checkout", nil)
	e.operator().expect(200, "PATCH", "/v1/admin/workspaces/"+bigID, map[string]any{"plan": "enterprise"})
	e.subscriptionEvent("deleted", f.customer(1), "sub_big", "canceled", now, false)
	e.subscriptionEvent("updated", f.customer(1), "sub_big", "active", now.Add(time.Second), false)
	if plan, b := workspaceBilling(t, big); plan != "enterprise" || b["status"] != nil {
		t.Fatalf("enterprise after webhooks: %s %v", plan, b)
	}

	// A checkout naming a workspace that has another customer is ignored.
	small, smallID := e.billingOwner("Small Co")
	small.expect(200, "POST", "/v1/admin/workspace/billing/checkout", nil)
	session := map[string]any{"id": "cs_x", "object": "checkout.session", "mode": "subscription", "client_reference_id": smallID, "customer": f.customer(99), "subscription": "sub_other"}
	if res := e.stripeEvent(nextEventID(), "checkout.session.completed", now, session, now); res.status != 200 {
		t.Fatalf("mismatched checkout: %d %s", res.status, res.body)
	}
	// ...so the other customer's subscription doesn't upgrade it.
	e.subscriptionEvent("created", f.customer(99), "sub_other", "active", now, false)
	if plan, _ := workspaceBilling(t, small); plan != "free" {
		t.Fatalf("another customer's subscription upgraded the workspace: %s", plan)
	}
	// Its own customer's does.
	e.subscriptionEvent("created", f.customer(2), "sub_small", "trialing", now, false)
	if plan, b := workspaceBilling(t, small); plan != "pro" || b["status"] != "trialing" {
		t.Fatalf("trialing: %s %v", plan, b)
	}
	// Events for customers we don't know are acknowledged and ignored.
	if res := e.subscriptionEvent("updated", f.customer(98), "sub_unknown", "active", now, false); res.status != 200 {
		t.Fatalf("unknown customer: %d %s", res.status, res.body)
	}
}
