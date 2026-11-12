package stripe

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

const secret = "whsec_test_secret"

func TestVerifySignature(t *testing.T) {
	payload := []byte(`{"id":"evt_1","type":"customer.subscription.updated"}`)
	now := time.Unix(1_800_000_000, 0)
	good := SignatureHeader(payload, secret, now)
	ts := strconv.FormatInt(now.Unix(), 10)
	other := hex.EncodeToString(Sign(payload, "whsec_other", now.Unix()))

	cases := []struct {
		name    string
		payload []byte
		header  string
		secret  string
		now     time.Time
		ok      bool
	}{
		{"valid", payload, good, secret, now, true},
		{"valid a little later", payload, good, secret, now.Add(4 * time.Minute), true},
		{"any v1 may match", payload, "t=" + ts + ",v1=" + other + ",v1=" + hex.EncodeToString(Sign(payload, secret, now.Unix())), secret, now, true},
		{"unknown schemes are ignored", payload, good + ",v0=abc", secret, now, true},
		{"too old", payload, good, secret, now.Add(6 * time.Minute), false},
		{"from the future", payload, good, secret, now.Add(-6 * time.Minute), false},
		{"payload changed", []byte(`{"id":"evt_2"}`), good, secret, now, false},
		{"wrong secret", payload, good, "whsec_other", now, false},
		{"only another secret's signature", payload, "t=" + ts + ",v1=" + other, secret, now, false},
		{"timestamp changed", payload, "t=" + strconv.FormatInt(now.Unix()+1, 10) + good[len("t=")+len(ts):], secret, now, false},
		{"no timestamp", payload, good[len("t=")+len(ts)+1:], secret, now, false},
		{"no signature", payload, "t=" + ts, secret, now, false},
		{"garbage", payload, "nonsense", secret, now, false},
		{"empty header", payload, "", secret, now, false},
		{"no secret configured", payload, good, "", now, false},
		{"bad timestamp", payload, "t=abc," + good[len("t=")+len(ts)+1:], secret, now, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := VerifySignature(c.payload, c.header, c.secret, c.now)
			if c.ok && err != nil {
				t.Fatalf("rejected: %v", err)
			}
			if !c.ok && !errors.Is(err, ErrBadSignature) {
				t.Fatalf("accepted (err=%v)", err)
			}
		})
	}
}

func TestExpandableID(t *testing.T) {
	var s CheckoutSession
	if err := json.Unmarshal([]byte(`{"customer":"cus_1","subscription":{"id":"sub_1","status":"active"}}`), &s); err != nil {
		t.Fatal(err)
	}
	if s.Customer != "cus_1" || s.Subscription != "sub_1" {
		t.Fatalf("got %+v", s)
	}
	if err := json.Unmarshal([]byte(`{"customer":null}`), &s); err != nil || s.Customer != "" {
		t.Fatalf("null: %v %q", err, s.Customer)
	}
}

func TestPeriodEnd(t *testing.T) {
	var old, current Subscription
	_ = json.Unmarshal([]byte(`{"current_period_end":1800000000}`), &old)
	_ = json.Unmarshal([]byte(`{"items":{"data":[{"current_period_end":1800000100}]}}`), &current)
	if end, ok := old.PeriodEnd(); !ok || end.Unix() != 1_800_000_000 {
		t.Fatalf("old API: %v %v", end, ok)
	}
	if end, ok := current.PeriodEnd(); !ok || end.Unix() != 1_800_000_100 {
		t.Fatalf("current API: %v %v", end, ok)
	}
	if _, ok := (Subscription{}).PeriodEnd(); ok {
		t.Fatal("no period end")
	}
}

func TestClient(t *testing.T) {
	var got *http.Request
	var form map[string][]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		got, form = r, r.PostForm
		switch r.URL.Path {
		case "/v1/customers":
			_, _ = w.Write([]byte(`{"id":"cus_123"}`))
		case "/v1/checkout/sessions":
			_, _ = w.Write([]byte(`{"id":"cs_1","url":"https://checkout.stripe.com/c/pay/cs_1"}`))
		default:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":{"type":"invalid_request_error","code":"resource_missing","message":"No such customer"}}`))
		}
	}))
	defer srv.Close()
	c := New("sk_test_key", srv.URL+"/")
	ctx := context.Background()

	id, err := c.CreateCustomer(ctx, "Acme", "", map[string]string{"workspace_id": "w1"}, "idem-1")
	if err != nil || id != "cus_123" {
		t.Fatalf("customer: %q %v", id, err)
	}
	if got.Header.Get("Authorization") != "Bearer sk_test_key" || got.Header.Get("Idempotency-Key") != "idem-1" || form["metadata[workspace_id]"][0] != "w1" {
		t.Fatalf("customer request: %v %v", got.Header, form)
	}

	u, err := c.CreateCheckoutSession(ctx, CheckoutParams{Customer: "cus_123", Price: "price_pro", ClientReferenceID: "w1",
		SuccessURL: "https://auth.test/dashboard/#/workspace?billing=success", CancelURL: "https://auth.test/dashboard/#/workspace",
		Metadata: map[string]string{"workspace_id": "w1"}}, "")
	if err != nil || u != "https://checkout.stripe.com/c/pay/cs_1" {
		t.Fatalf("checkout: %q %v", u, err)
	}
	for k, v := range map[string]string{"mode": "subscription", "line_items[0][price]": "price_pro", "client_reference_id": "w1",
		"subscription_data[metadata][workspace_id]": "w1", "success_url": "https://auth.test/dashboard/#/workspace?billing=success"} {
		if form[k][0] != v {
			t.Errorf("checkout %s = %q, want %q", k, form[k], v)
		}
	}

	_, err = c.CreatePortalSession(ctx, "cus_missing", "https://auth.test/")
	var se *Error
	if !errors.As(err, &se) || se.Status != 400 || se.Code != "resource_missing" {
		t.Fatalf("portal error: %v", err)
	}
}
