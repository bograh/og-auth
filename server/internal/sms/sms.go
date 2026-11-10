// Package sms sends text messages for one-time sign-in codes (AUTH-5). The
// provider is pluggable; Twilio is built in.
package sms

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Sender sends one text message. Implementations must never log the body:
// it carries a sign-in code.
type Sender interface {
	Send(ctx context.Context, to, body string) error
}

// ErrNotConfigured is returned when no SMS provider is set up.
var ErrNotConfigured = errors.New("sms: no provider configured")

// E164 matches an international phone number, e.g. +233241234567.
var E164 = regexp.MustCompile(`^\+[1-9][0-9]{6,14}$`)

// Discard is the sender when no provider is configured.
type Discard struct{}

// Send implements Sender.
func (Discard) Send(context.Context, string, string) error { return ErrNotConfigured }

// Twilio sends through Twilio's Messages API.
type Twilio struct {
	AccountSID string
	AuthToken  string
	From       string
	// BaseURL defaults to https://api.twilio.com; tests point it elsewhere.
	BaseURL string
	Client  *http.Client
}

// Send implements Sender.
func (t Twilio) Send(ctx context.Context, to, body string) error {
	base := t.BaseURL
	if base == "" {
		base = "https://api.twilio.com"
	}
	client := t.Client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	form := url.Values{"To": {to}, "From": {t.From}, "Body": {body}}
	endpoint := strings.TrimRight(base, "/") + "/2010-04-01/Accounts/" + url.PathEscape(t.AccountSID) + "/Messages.json"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return fmt.Errorf("sms: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(t.AccountSID, t.AuthToken)
	res, err := client.Do(req)
	if err != nil {
		// Never include the request: it carries the code and the token.
		return errors.New("sms: could not reach Twilio")
	}
	_ = res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return fmt.Errorf("sms: Twilio answered %d", res.StatusCode)
	}
	return nil
}
