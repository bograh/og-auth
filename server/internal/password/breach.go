package password

import (
	"bufio"
	"context"
	"crypto/sha1" //nolint:gosec // SHA-1 is mandated by the HIBP range API, not used for security
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// BreachChecker reports whether a password is known to be compromised.
type BreachChecker interface {
	// Breached returns an error only when the check itself could not run.
	Breached(ctx context.Context, password string) (bool, error)
}

// NoBreachCheck disables the breached-password check.
type NoBreachCheck struct{}

// Breached implements BreachChecker.
func (NoBreachCheck) Breached(context.Context, string) (bool, error) { return false, nil }

// HIBP checks passwords against the Have I Been Pwned range API using
// k-anonymity: only the first 5 hex characters of the SHA-1 leave the
// server, never the password or its full hash.
type HIBP struct {
	// BaseURL defaults to the public API.
	BaseURL string
	Client  *http.Client
}

const hibpDefaultURL = "https://api.pwnedpasswords.com"

// Breached implements BreachChecker.
func (h HIBP) Breached(ctx context.Context, password string) (bool, error) {
	sum := sha1.Sum([]byte(password)) //nolint:gosec // see import
	digest := strings.ToUpper(hex.EncodeToString(sum[:]))
	prefix, suffix := digest[:5], digest[5:]

	base := h.BaseURL
	if base == "" {
		base = hibpDefaultURL
	}
	client := h.Client
	if client == nil {
		client = &http.Client{Timeout: 3 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/range/"+prefix, nil)
	if err != nil {
		return false, fmt.Errorf("password: breach check: %w", err)
	}
	// Padding hides which prefix bucket was queried from response sizes.
	req.Header.Set("Add-Padding", "true")
	req.Header.Set("User-Agent", "og-auth")
	res, err := client.Do(req)
	if err != nil {
		return false, fmt.Errorf("password: breach check unavailable")
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return false, fmt.Errorf("password: breach check returned status %d", res.StatusCode)
	}
	sc := bufio.NewScanner(res.Body)
	for sc.Scan() {
		line, count, found := strings.Cut(strings.TrimSpace(sc.Text()), ":")
		// Padded entries carry a count of 0 and must be ignored.
		if found && strings.EqualFold(line, suffix) && strings.TrimSpace(count) != "0" {
			return true, nil
		}
	}
	return false, sc.Err()
}
