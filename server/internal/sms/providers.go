package sms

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

func client(c *http.Client) *http.Client {
	if c != nil {
		return c
	}
	return &http.Client{Timeout: 10 * time.Second}
}

// Vonage sends through Vonage's (Nexmo's) SMS API.
type Vonage struct {
	APIKey    string
	APISecret string
	// From is a number or an alphanumeric sender ID where allowed.
	From string
	// BaseURL defaults to https://rest.nexmo.com; tests point it elsewhere.
	BaseURL string
	Client  *http.Client
}

// Send implements Sender.
func (v Vonage) Send(ctx context.Context, to, body string) error {
	base := v.BaseURL
	if base == "" {
		base = "https://rest.nexmo.com"
	}
	form := url.Values{"api_key": {v.APIKey}, "api_secret": {v.APISecret}, "from": {strings.TrimPrefix(v.From, "+")},
		"to": {strings.TrimPrefix(to, "+")}, "text": {body}, "type": {"unicode"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(base, "/")+"/sms/json", strings.NewReader(form.Encode()))
	if err != nil {
		return fmt.Errorf("sms: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := client(v.Client).Do(req)
	if err != nil {
		return errors.New("sms: could not reach Vonage")
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("sms: Vonage answered %d", res.StatusCode)
	}
	// Vonage answers 200 even when a message is refused; the status is in
	// the body ("0" is success).
	var out struct {
		Messages []struct {
			Status string `json:"status"`
		} `json:"messages"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&out); err != nil || len(out.Messages) == 0 {
		return errors.New("sms: Vonage's answer could not be read")
	}
	if s := out.Messages[0].Status; s != "0" {
		return fmt.Errorf("sms: Vonage refused the message (status %s)", s)
	}
	return nil
}

// MessageBird sends through MessageBird's (Bird's) Messages API.
type MessageBird struct {
	AccessKey string
	// From is the originator: a number or an alphanumeric sender ID.
	From string
	// BaseURL defaults to https://rest.messagebird.com; tests point it elsewhere.
	BaseURL string
	Client  *http.Client
}

// Send implements Sender.
func (m MessageBird) Send(ctx context.Context, to, body string) error {
	base := m.BaseURL
	if base == "" {
		base = "https://rest.messagebird.com"
	}
	payload, _ := json.Marshal(map[string]any{"originator": strings.TrimPrefix(m.From, "+"), "recipients": []string{strings.TrimPrefix(to, "+")}, "body": body})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(base, "/")+"/messages", strings.NewReader(string(payload)))
	if err != nil {
		return fmt.Errorf("sms: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "AccessKey "+m.AccessKey)
	res, err := client(m.Client).Do(req)
	if err != nil {
		return errors.New("sms: could not reach MessageBird")
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusCreated && res.StatusCode != http.StatusOK {
		return fmt.Errorf("sms: MessageBird answered %d", res.StatusCode)
	}
	return nil
}

// Allowed reports whether phone (E.164) starts with one of the allowed
// calling-code prefixes, such as "+233" or "+1". No prefixes allows all.
func Allowed(phone string, prefixes []string) bool {
	if len(prefixes) == 0 {
		return true
	}
	for _, p := range prefixes {
		if strings.HasPrefix(phone, p) {
			return true
		}
	}
	return false
}
