package ogauth

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

func sign(secret string, ts time.Time, body []byte) string {
	t := strconv.FormatInt(ts.Unix(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(t + "."))
	mac.Write(body)
	return "t=" + t + ",v1=" + hex.EncodeToString(mac.Sum(nil))
}

func TestVerifyWebhook(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	body := []byte(`{"id":"evt_1","type":"user.created","created_at":"2026-11-10T12:00:00Z","data":{"user":{"id":"u1"}}}`)
	good := sign("whsec_a", now, body)

	if err := VerifyWebhook("whsec_a", good, body, WebhookTolerance, now.Add(time.Minute)); err != nil {
		t.Fatalf("good signature: %v", err)
	}
	// During secret rotation a header may carry several v1 signatures.
	if err := VerifyWebhook("whsec_a", good+",v1=deadbeef", body, WebhookTolerance, now); err != nil {
		t.Fatalf("multiple signatures: %v", err)
	}
	for name, tc := range map[string]struct {
		secret, header string
		body           []byte
		at             time.Time
	}{
		"wrong secret":    {"whsec_b", good, body, now},
		"tampered body":   {"whsec_a", good, bytes.Replace(body, []byte("u1"), []byte("u2"), 1), now},
		"replayed later":  {"whsec_a", good, body, now.Add(6 * time.Minute)},
		"from the future": {"whsec_a", good, body, now.Add(-6 * time.Minute)},
		"no header":       {"whsec_a", "", body, now},
		"no timestamp":    {"whsec_a", "v1=abc", body, now},
		"garbage":         {"whsec_a", "t=x,v1=zz", body, now},
	} {
		if err := VerifyWebhook(tc.secret, tc.header, tc.body, WebhookTolerance, tc.at); !errors.Is(err, ErrInvalidWebhook) {
			t.Errorf("%s: %v", name, err)
		}
	}

	r := httptest.NewRequest("POST", "/hooks", bytes.NewReader(body))
	r.Header.Set("Og-Auth-Signature", sign("whsec_a", time.Now(), body))
	ev, err := ParseWebhook(r, "whsec_a")
	if err != nil || ev.ID != "evt_1" || ev.Type != "user.created" || string(ev.Data) != `{"user":{"id":"u1"}}` {
		t.Fatalf("ParseWebhook: %+v %v", ev, err)
	}
}
