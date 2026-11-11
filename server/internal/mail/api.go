package mail

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/og-auth/og-auth/server/internal/awssig"
	"github.com/og-auth/og-auth/server/internal/config"
)

// Email providers' HTTP APIs (NTF-1). Each sender posts one message as
// JSON. Errors name the provider and HTTP status, never the message or the
// provider's response body, which can echo addresses.

var apiClient = &http.Client{Timeout: 15 * time.Second}

// API is a Sender for an email provider's HTTP API.
type API struct {
	cfg  config.Email
	base string
	now  func() time.Time
}

// Default API endpoints, by provider.
var apiBase = map[string]string{
	config.EmailSendGrid: "https://api.sendgrid.com",
	config.EmailResend:   "https://api.resend.com",
	config.EmailPostmark: "https://api.postmarkapp.com",
}

// NewAPI returns the HTTP API sender for cfg.Provider. base overrides the
// provider's endpoint (tests); empty means the real one.
func NewAPI(cfg config.Email, base string) *API {
	if base == "" {
		base = apiBase[cfg.Provider]
		if cfg.Provider == config.EmailSES {
			base = "https://email." + cfg.SES.Region + ".amazonaws.com"
		}
	}
	return &API{cfg: cfg, base: base, now: time.Now}
}

// Send implements Sender.
func (a *API) Send(ctx context.Context, msg Message) error {
	var (
		path string
		body any
		hdr  = http.Header{}
		from = a.cfg.From
	)
	if msg.From != "" {
		from = msg.From
	}
	switch a.cfg.Provider {
	case config.EmailSendGrid:
		path = "/v3/mail/send"
		hdr.Set("Authorization", "Bearer "+a.cfg.APIKey.Reveal())
		content := []map[string]string{{"type": "text/plain", "value": msg.Text}}
		if msg.HTML != "" {
			content = append(content, map[string]string{"type": "text/html", "value": msg.HTML})
		}
		body = map[string]any{
			"personalizations": []any{map[string]any{"to": []any{map[string]string{"email": msg.To}}}},
			"from":             map[string]string{"email": from},
			"subject":          msg.Subject,
			"content":          content,
		}
	case config.EmailResend:
		path = "/emails"
		hdr.Set("Authorization", "Bearer "+a.cfg.APIKey.Reveal())
		body = map[string]any{"from": from, "to": []string{msg.To}, "subject": msg.Subject, "text": msg.Text, "html": msg.HTML}
	case config.EmailPostmark:
		path = "/email"
		hdr.Set("X-Postmark-Server-Token", a.cfg.APIKey.Reveal())
		body = map[string]any{"From": from, "To": msg.To, "Subject": msg.Subject, "TextBody": msg.Text, "HtmlBody": msg.HTML,
			"MessageStream": "outbound"}
	case config.EmailSES:
		path = "/v2/email/outbound-emails"
		part := func(s string) map[string]string { return map[string]string{"Data": s, "Charset": "UTF-8"} }
		b := map[string]any{"Text": part(msg.Text)}
		if msg.HTML != "" {
			b["Html"] = part(msg.HTML)
		}
		body = map[string]any{
			"FromEmailAddress": from,
			"Destination":      map[string]any{"ToAddresses": []string{msg.To}},
			"Content":          map[string]any{"Simple": map[string]any{"Subject": part(msg.Subject), "Body": b}},
		}
	default:
		return fmt.Errorf("mail: unknown provider %q", a.cfg.Provider)
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("mail: encode: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.base+path, bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("mail: %s request: %w", a.cfg.Provider, err)
	}
	req.Header = hdr
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if a.cfg.Provider == config.EmailSES {
		creds := awssig.Credentials{AccessKeyID: a.cfg.SES.AccessKeyID, SecretAccessKey: a.cfg.SES.SecretAccessKey.Reveal(),
			SessionToken: a.cfg.SES.SessionToken.Reveal()}
		if err := awssig.Sign(req, creds, a.cfg.SES.Region, "ses", a.now()); err != nil {
			return fmt.Errorf("mail: sign: %w", err)
		}
	}
	res, err := apiClient.Do(req)
	if err != nil {
		return fmt.Errorf("mail: %s unreachable: %w", a.cfg.Provider, err)
	}
	defer func() { _ = res.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 64<<10))
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return fmt.Errorf("mail: %s answered HTTP %d", a.cfg.Provider, res.StatusCode)
	}
	return nil
}
