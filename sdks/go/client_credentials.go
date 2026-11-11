package ogauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// ClientCredentials gets access tokens for a machine app (type m2m) with the
// OAuth 2.0 client credentials grant (M2M-2), for calling your own APIs as a
// service. Tokens are cached and renewed shortly before they expire. It is
// safe for concurrent use; the zero value is not usable.
type ClientCredentials struct {
	// Issuer is your Og-Auth server's public URL.
	Issuer string
	// ClientID and ClientSecret are the machine app's ID and secret.
	ClientID, ClientSecret string
	// Scopes asks for a subset of the app's allowed scopes. Empty asks
	// for all of them.
	Scopes []string
	// HTTPClient defaults to a client with a 10-second timeout.
	HTTPClient *http.Client

	mu      sync.Mutex
	token   string
	renewAt time.Time
}

// Token returns a valid access token, fetching a new one when needed. Its
// signature matches the token function of the gRPC credentials helper.
func (c *ClientCredentials) Token(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && time.Now().Before(c.renewAt) {
		return c.token, nil
	}
	form := url.Values{"grant_type": {"client_credentials"}}
	if len(c.Scopes) > 0 {
		form.Set("scope", strings.Join(c.Scopes, " "))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.Issuer, "/")+"/oauth2/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("ogauth: token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(url.QueryEscape(c.ClientID), url.QueryEscape(c.ClientSecret))
	hc := c.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	res, err := hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("ogauth: token request: %w", err)
	}
	defer res.Body.Close()
	var body struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
		Error       string `json:"error"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&body); err != nil {
		return "", fmt.Errorf("ogauth: token response: HTTP %d", res.StatusCode)
	}
	if res.StatusCode != http.StatusOK || body.AccessToken == "" {
		// The error code only: descriptions may echo request details.
		return "", fmt.Errorf("ogauth: token request refused: HTTP %d %s", res.StatusCode, body.Error)
	}
	if body.ExpiresIn <= 0 {
		return "", errors.New("ogauth: token response without expires_in")
	}
	life := time.Duration(body.ExpiresIn) * time.Second
	// Renew with a fifth of the lifetime left (at most a minute early).
	c.token, c.renewAt = body.AccessToken, time.Now().Add(life-min(life/5, time.Minute))
	return c.token, nil
}
