// Package webhook signs outgoing webhook requests (EVT-2) and sends them
// with an HTTP client that refuses to reach internal networks.
package webhook

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"syscall"
	"time"
)

// Header names on every delivery.
const (
	HeaderID        = "Og-Auth-Webhook-Id"
	HeaderTimestamp = "Og-Auth-Webhook-Timestamp"
	HeaderSignature = "Og-Auth-Signature"
)

// Sign returns the signature header value for body sent at ts:
// "t=<unix seconds>,v1=<hex HMAC-SHA256 of "<t>.<body>">". Receivers
// recompute it and reject timestamps older than 5 minutes (replay window).
func Sign(secret []byte, ts time.Time, body []byte) string {
	t := strconv.FormatInt(ts.Unix(), 10)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(t))
	mac.Write([]byte("."))
	mac.Write(body)
	return "t=" + t + ",v1=" + hex.EncodeToString(mac.Sum(nil))
}

// ErrBlockedAddress is returned when a webhook URL resolves to an address
// Og-Auth must not call.
var ErrBlockedAddress = errors.New("webhook: destination address is not allowed")

// blocked reports whether addr is loopback, private, link-local (which
// includes cloud metadata endpoints such as 169.254.169.254), shared
// carrier-grade NAT space, multicast or unspecified.
func blocked(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() ||
		netip.MustParsePrefix("100.64.0.0/10").Contains(addr) || // CGNAT
		netip.MustParsePrefix("192.0.0.0/24").Contains(addr) || // IETF protocol assignments
		netip.MustParsePrefix("198.18.0.0/15").Contains(addr) || // benchmarking
		netip.MustParsePrefix("64:ff9b::/96").Contains(addr) // NAT64 can map to private IPv4
}

// NewClient returns the client used for deliveries. Unless allowPrivate
// is set, it refuses to connect to non-public addresses. The check runs on
// the address actually dialled, after DNS resolution, so a hostname that
// resolves to an internal address (or is rebound to one) is caught.
// Redirects are not followed: a public endpoint must not be able to bounce
// the request inward.
func NewClient(allowPrivate bool, timeout time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	if !allowPrivate {
		dialer.Control = func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return ErrBlockedAddress
			}
			ip, err := netip.ParseAddr(host)
			if err != nil || blocked(ip) {
				return ErrBlockedAddress
			}
			return nil
		}
	}
	transport := &http.Transport{
		DialContext:           dialer.DialContext,
		Proxy:                 nil, // a proxy would bypass the address check
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: timeout,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       90 * time.Second,
	}
	return &http.Client{
		Timeout:       timeout,
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Deliver POSTs body to url with the signature headers and reports the
// HTTP status. Errors never include the body, which can contain PII.
func Deliver(ctx context.Context, client *http.Client, url, id string, secret []byte, body []byte, now time.Time) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytesReader(body))
	if err != nil {
		return 0, fmt.Errorf("webhook: invalid endpoint URL")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Og-Auth-Webhooks/1")
	req.Header.Set(HeaderID, id)
	req.Header.Set(HeaderTimestamp, strconv.FormatInt(now.Unix(), 10))
	req.Header.Set(HeaderSignature, Sign(secret, now, body))
	res, err := client.Do(req)
	if err != nil {
		if errors.Is(err, ErrBlockedAddress) {
			return 0, ErrBlockedAddress
		}
		var nerr net.Error
		if errors.As(err, &nerr) && nerr.Timeout() {
			return 0, errors.New("webhook: endpoint timed out")
		}
		return 0, errors.New("webhook: could not connect to endpoint")
	}
	_ = res.Body.Close()
	return res.StatusCode, nil
}

// Call POSTs a signed body like Deliver and returns the response body, up to
// maxResponse bytes, for synchronous hooks that answer with a decision.
func Call(ctx context.Context, client *http.Client, url, id string, secret []byte, body []byte, now time.Time, maxResponse int64) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytesReader(body))
	if err != nil {
		return 0, nil, fmt.Errorf("webhook: invalid hook URL")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Og-Auth-Hooks/1")
	req.Header.Set(HeaderID, id)
	req.Header.Set(HeaderTimestamp, strconv.FormatInt(now.Unix(), 10))
	req.Header.Set(HeaderSignature, Sign(secret, now, body))
	res, err := client.Do(req)
	if err != nil {
		if errors.Is(err, ErrBlockedAddress) {
			return 0, nil, ErrBlockedAddress
		}
		var nerr net.Error
		if errors.As(err, &nerr) && nerr.Timeout() || errors.Is(err, context.DeadlineExceeded) {
			return 0, nil, errors.New("webhook: hook timed out")
		}
		return 0, nil, errors.New("webhook: could not connect to hook")
	}
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	if err != nil {
		return res.StatusCode, nil, errors.New("webhook: could not read hook response")
	}
	if int64(len(raw)) > maxResponse {
		return res.StatusCode, nil, errors.New("webhook: hook response too large")
	}
	return res.StatusCode, raw, nil
}
