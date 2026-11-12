package stripe

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"
)

// Tolerance is how old a webhook delivery's signature may be.
const Tolerance = 5 * time.Minute

// ErrBadSignature means a webhook delivery's Stripe-Signature header is
// missing, malformed, wrong or too old.
var ErrBadSignature = errors.New("stripe: webhook signature is invalid")

// VerifySignature checks a Stripe-Signature header ("t=...,v1=...,v1=...")
// against the raw payload: HMAC-SHA256 with the endpoint's signing secret
// over "t.payload". Any v1 signature may match (Stripe sends several while
// a secret is being rolled), and the timestamp must be within Tolerance of
// now, against replays.
func VerifySignature(payload []byte, header, secret string, now time.Time) error {
	if secret == "" || header == "" {
		return ErrBadSignature
	}
	var (
		ts   int64 = -1
		sigs [][]byte
	)
	for _, part := range strings.Split(header, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		switch k {
		case "t":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return ErrBadSignature
			}
			ts = n
		case "v1":
			if sig, err := hex.DecodeString(v); err == nil && len(sig) == sha256.Size {
				sigs = append(sigs, sig)
			}
		}
	}
	if ts < 0 || len(sigs) == 0 {
		return ErrBadSignature
	}
	if age := now.Sub(time.Unix(ts, 0)); age > Tolerance || age < -Tolerance {
		return ErrBadSignature
	}
	want := Sign(payload, secret, ts)
	ok := false
	for _, sig := range sigs {
		// Check every candidate, so timing says nothing about which matched.
		if hmac.Equal(sig, want) {
			ok = true
		}
	}
	if !ok {
		return ErrBadSignature
	}
	return nil
}

// Sign computes the v1 signature of payload at timestamp ts.
func Sign(payload []byte, secret string, ts int64) []byte {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(strconv.FormatInt(ts, 10)))
	mac.Write([]byte("."))
	mac.Write(payload)
	return mac.Sum(nil)
}

// SignatureHeader builds a Stripe-Signature header for payload, as Stripe
// would (tests, and the Stripe CLI's local forwarding does the same).
func SignatureHeader(payload []byte, secret string, at time.Time) string {
	ts := at.Unix()
	return "t=" + strconv.FormatInt(ts, 10) + ",v1=" + hex.EncodeToString(Sign(payload, secret, ts))
}

// Event is a webhook event. Data.Object is decoded according to Type.
type Event struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Created int64  `json:"created"`
	Data    struct {
		Object json.RawMessage `json:"object"`
	} `json:"data"`
}

// ParseEvent decodes a (verified) webhook payload.
func ParseEvent(payload []byte) (Event, error) {
	var ev Event
	if err := json.Unmarshal(payload, &ev); err != nil {
		return ev, errors.New("stripe: event is not valid JSON")
	}
	if ev.ID == "" || ev.Type == "" {
		return ev, errors.New("stripe: event without an id or type")
	}
	return ev, nil
}

// ID is an expandable reference: Stripe sends an object's ID, or the
// object itself when expanded.
type ID string

// UnmarshalJSON accepts "id", {"id": "..."} or null.
func (i *ID) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	switch {
	case bytes.Equal(b, []byte("null")):
		*i = ""
		return nil
	case len(b) > 0 && b[0] == '"':
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		*i = ID(s)
		return nil
	default:
		var obj struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(b, &obj); err != nil {
			return err
		}
		*i = ID(obj.ID)
		return nil
	}
}

// CheckoutSession is the part of a Checkout Session we use.
type CheckoutSession struct {
	ID                string `json:"id"`
	Mode              string `json:"mode"`
	ClientReferenceID string `json:"client_reference_id"`
	Customer          ID     `json:"customer"`
	Subscription      ID     `json:"subscription"`
}

// Subscription is the part of a subscription we use.
type Subscription struct {
	ID                string `json:"id"`
	Customer          ID     `json:"customer"`
	Status            string `json:"status"`
	CancelAtPeriodEnd bool   `json:"cancel_at_period_end"`
	// CurrentPeriodEnd is on the subscription in API versions before
	// 2025-03-31, and on its items after.
	CurrentPeriodEnd int64 `json:"current_period_end"`
	Items            struct {
		Data []struct {
			CurrentPeriodEnd int64 `json:"current_period_end"`
		} `json:"data"`
	} `json:"items"`
}

// PeriodEnd returns when the current billing period ends, if known.
func (s Subscription) PeriodEnd() (time.Time, bool) {
	end := s.CurrentPeriodEnd
	for _, it := range s.Items.Data {
		end = max(end, it.CurrentPeriodEnd)
	}
	if end <= 0 {
		return time.Time{}, false
	}
	return time.Unix(end, 0).UTC(), true
}
