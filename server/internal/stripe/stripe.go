// Package stripe is a small Stripe API client: just what hosted mode needs
// to sell the Pro plan (customers, Checkout, the customer portal) and to
// verify webhook deliveries. It speaks the REST API directly: form-encoded
// requests with the secret key as a bearer token.
package stripe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// DefaultAPIBase is Stripe's API.
const DefaultAPIBase = "https://api.stripe.com"

// maxResponse caps what we read from Stripe.
const maxResponse = 1 << 20

// Client calls the Stripe API.
type Client struct {
	secretKey string
	base      string
	http      *http.Client
}

// New returns a client for the given secret key. base is the API base URL
// (DefaultAPIBase when empty); tests point it at a fake.
func New(secretKey, base string) *Client {
	if base == "" {
		base = DefaultAPIBase
	}
	return &Client{secretKey: secretKey, base: strings.TrimRight(base, "/"), http: &http.Client{Timeout: 20 * time.Second}}
}

// Error is an error answer from Stripe. Message is Stripe's description,
// which never contains the secret key.
type Error struct {
	Status  int
	Type    string
	Code    string
	Message string
}

func (e *Error) Error() string {
	return fmt.Sprintf("stripe: %d %s %s: %s", e.Status, e.Type, e.Code, e.Message)
}

// post sends a form-encoded POST and decodes the JSON answer into out.
func (c *Client) post(ctx context.Context, path string, form url.Values, idempotencyKey string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+path, strings.NewReader(form.Encode()))
	if err != nil {
		return fmt.Errorf("stripe: build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.secretKey)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if idempotencyKey != "" {
		req.Header.Set("Idempotency-Key", idempotencyKey)
	}
	res, err := c.http.Do(req)
	if err != nil {
		// *url.Error names the URL, which holds no secret.
		return fmt.Errorf("stripe: %s: %w", path, err)
	}
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxResponse))
	if err != nil {
		return fmt.Errorf("stripe: read %s: %w", path, err)
	}
	if res.StatusCode/100 != 2 {
		var body struct {
			Error struct {
				Type    string `json:"type"`
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		_ = json.Unmarshal(raw, &body)
		return &Error{Status: res.StatusCode, Type: body.Error.Type, Code: body.Error.Code, Message: body.Error.Message}
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("stripe: decode %s: %w", path, err)
	}
	return nil
}

// CreateCustomer creates a customer and returns its ID. The idempotency
// key makes concurrent or retried calls for the same thing return the
// same customer.
func (c *Client) CreateCustomer(ctx context.Context, name, email string, metadata map[string]string, idempotencyKey string) (string, error) {
	form := url.Values{}
	if name != "" {
		form.Set("name", name)
	}
	if email != "" {
		form.Set("email", email)
	}
	for k, v := range metadata {
		form.Set("metadata["+k+"]", v)
	}
	var out struct {
		ID string `json:"id"`
	}
	if err := c.post(ctx, "/v1/customers", form, idempotencyKey, &out); err != nil {
		return "", err
	}
	if out.ID == "" {
		return "", errors.New("stripe: customer without an id")
	}
	return out.ID, nil
}

// CheckoutParams describes a subscription Checkout Session.
type CheckoutParams struct {
	Customer          string
	Price             string
	ClientReferenceID string
	SuccessURL        string
	CancelURL         string
	// Metadata goes on the session and on the subscription it creates.
	Metadata map[string]string
}

// CreateCheckoutSession starts a subscription Checkout and returns the URL
// to send the customer to.
func (c *Client) CreateCheckoutSession(ctx context.Context, p CheckoutParams, idempotencyKey string) (string, error) {
	form := url.Values{
		"mode":                    {"subscription"},
		"customer":                {p.Customer},
		"client_reference_id":     {p.ClientReferenceID},
		"line_items[0][price]":    {p.Price},
		"line_items[0][quantity]": {"1"},
		"success_url":             {p.SuccessURL},
		"cancel_url":              {p.CancelURL},
	}
	for k, v := range p.Metadata {
		form.Set("metadata["+k+"]", v)
		form.Set("subscription_data[metadata]["+k+"]", v)
	}
	return c.sessionURL(ctx, "/v1/checkout/sessions", form, idempotencyKey)
}

// CreatePortalSession opens the customer portal and returns its URL.
func (c *Client) CreatePortalSession(ctx context.Context, customer, returnURL string) (string, error) {
	return c.sessionURL(ctx, "/v1/billing_portal/sessions", url.Values{"customer": {customer}, "return_url": {returnURL}}, "")
}

func (c *Client) sessionURL(ctx context.Context, path string, form url.Values, idempotencyKey string) (string, error) {
	var out struct {
		URL string `json:"url"`
	}
	if err := c.post(ctx, path, form, idempotencyKey, &out); err != nil {
		return "", err
	}
	if u, err := url.Parse(out.URL); err != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return "", fmt.Errorf("stripe: %s answered without a usable url", path)
	}
	return out.URL, nil
}
