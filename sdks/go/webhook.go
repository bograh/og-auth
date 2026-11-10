package ogauth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// WebhookTolerance is the default replay window for webhook signatures.
const WebhookTolerance = 5 * time.Minute

// ErrInvalidWebhook is returned for every webhook that must be rejected:
// missing or wrong signature, or a timestamp outside the tolerance.
var ErrInvalidWebhook = errors.New("ogauth: invalid webhook signature")

// WebhookEvent is a delivered event.
type WebhookEvent struct {
	ID        string          `json:"id"`
	Type      string          `json:"type"`
	CreatedAt time.Time       `json:"created_at"`
	Data      json.RawMessage `json:"data"`
}

// VerifyWebhook checks the Og-Auth-Signature header against body (SDK-GO-6).
// Pass the raw request body, before any JSON decoding.
func VerifyWebhook(secret, signatureHeader string, body []byte, tolerance time.Duration, now time.Time) error {
	var ts string
	var sigs []string
	for _, part := range strings.Split(signatureHeader, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		switch k {
		case "t":
			ts = v
		case "v1":
			sigs = append(sigs, v) // several during secret rotation
		}
	}
	unix, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || len(sigs) == 0 {
		return ErrInvalidWebhook
	}
	if age := now.Sub(time.Unix(unix, 0)); age > tolerance || age < -tolerance {
		return ErrInvalidWebhook
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts + "."))
	mac.Write(body)
	want := mac.Sum(nil)
	for _, s := range sigs {
		got, err := hex.DecodeString(s)
		if err == nil && hmac.Equal(got, want) {
			return nil
		}
	}
	return ErrInvalidWebhook
}

// ParseWebhook reads, verifies and decodes a webhook request. Respond 2xx
// quickly; Og-Auth retries failed deliveries for 24 hours, so make your
// handling idempotent on WebhookEvent.ID.
func ParseWebhook(r *http.Request, secret string) (*WebhookEvent, error) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		return nil, ErrInvalidWebhook
	}
	if err := VerifyWebhook(secret, r.Header.Get("Og-Auth-Signature"), body, WebhookTolerance, time.Now()); err != nil {
		return nil, err
	}
	var ev WebhookEvent
	if err := json.Unmarshal(body, &ev); err != nil {
		return nil, ErrInvalidWebhook
	}
	return &ev, nil
}
