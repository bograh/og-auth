package ogauth

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// Errors returned by Verify. Use errors.Is.
var (
	// ErrInvalidToken covers every reason a token is not acceptable:
	// malformed, bad signature, wrong issuer or audience, expired.
	ErrInvalidToken = errors.New("ogauth: invalid token")
	// ErrRevoked means the token's session, or all of the user's sessions,
	// were revoked (strict mode only).
	ErrRevoked = errors.New("ogauth: session revoked")
	// ErrRevocationUnavailable means strict mode has lost contact with
	// Og-Auth for longer than MaxStaleness and FailOpen is not set.
	ErrRevocationUnavailable = errors.New("ogauth: revocation state unavailable")
)

const (
	accessTokenType = "at+jwt"
	maxTokenLen     = 8192
	verifiedCacheSz = 8192
)

// Config configures a Verifier.
type Config struct {
	// Issuer is your Og-Auth server's public URL. Required.
	Issuer string
	// Audience is the app ID tokens must have been issued for. Required
	// unless AnyAudience is set: accepting tokens minted for another app
	// is a classic confused-deputy bug.
	Audience string
	// AnyAudience accepts tokens for any app of this issuer.
	AnyAudience bool
	// AcceptMachineTokens also accepts client credentials tokens (M2M-2):
	// a machine app acting for itself, with no user or session. Off by
	// default, so an API for users never mistakes a service for a user.
	// Set Audience to the machine app's configured audience, and check
	// Claims.IsMachine and HasScope.
	AcceptMachineTokens bool

	// Strict enables near-real-time revocation (see the package docs).
	Strict bool
	// APIKey is an Og-Auth API key with the revocations:read scope.
	// Required in strict mode.
	APIKey string
	// FailOpen keeps accepting tokens when the revocation feed has been
	// unreachable for longer than MaxStaleness. The default is to reject
	// them (fail closed).
	FailOpen bool
	// MaxStaleness is how long strict mode tolerates losing contact with
	// Og-Auth. Default 60s.
	MaxStaleness time.Duration

	// Leeway is the clock skew tolerated when checking expiry. Default 5s.
	Leeway time.Duration
	// HTTPClient is used for JWKS and revocation requests.
	HTTPClient *http.Client
	// Logger receives operational warnings. Default: discard.
	Logger *slog.Logger
}

// Claims are the verified claims of an access token.
type Claims struct {
	// Subject is the user ID.
	Subject string
	// Audience is the app ID the token was issued for.
	Audience string
	// SessionID identifies the session; it is the unit of revocation.
	SessionID string
	// ID is the token's unique ID (jti).
	ID        string
	IssuedAt  time.Time
	ExpiresAt time.Time
	// AuthTime is when the user last actively authenticated.
	AuthTime time.Time
	// AMR lists the authentication methods used, e.g. "pwd", "otp", "mfa".
	AMR []string
	// ACR is the assurance level: "aal2" after a second factor, else "aal1".
	ACR         string
	Roles       []string
	Permissions []string
	// OrgID is the session's active organization, or "".
	OrgID string
	// ActorID is set when an operator is impersonating the user (support):
	// the operator's user ID. Consider refusing sensitive actions.
	ActorID string
	// ProjectID is the project the user belongs to (multi-project
	// tenancy). The audience already ties a token to one app, and so to one
	// project; this is for code serving several projects.
	ProjectID string
	// ClientID is set on machine tokens (client credentials): the machine
	// app's ID, also the Subject. SessionID, AMR and Roles are then empty.
	ClientID string
	// Scopes are the granted scopes: a machine client's, or those a user
	// granted a third-party app.
	Scopes []string

	kid     string
	payload []byte // the verified payload, for Custom
}

// standardClaims are the claims Og-Auth itself sets; Custom leaves them out.
var standardClaims = map[string]bool{
	"iss": true, "sub": true, "aud": true, "exp": true, "nbf": true, "iat": true, "jti": true, "sid": true,
	"auth_time": true, "amr": true, "acr": true, "org_id": true, "roles": true, "perms": true, "act": true,
	"pid": true, "scope": true, "client_id": true,
}

// Custom returns the claims added by the project's pre_token hook (SES-9),
// decoded on demand so verification stays fast for tokens without them.
func (c *Claims) Custom() map[string]any {
	var all map[string]any
	if json.Unmarshal(c.payload, &all) != nil {
		return nil
	}
	for k := range all {
		if standardClaims[k] {
			delete(all, k)
		}
	}
	return all
}

// Impersonated reports whether an operator is acting as the user.
func (c *Claims) Impersonated() bool { return c.ActorID != "" }

// HasMFA reports whether the session was authenticated with a second factor.
func (c *Claims) HasMFA() bool { return slices.Contains(c.AMR, "mfa") }

// IsMachine reports whether the token is a machine client's (client
// credentials) rather than a user's.
func (c *Claims) IsMachine() bool { return c.ClientID != "" && c.SessionID == "" }

// HasScope reports whether the token was granted scope.
func (c *Claims) HasScope(scope string) bool { return slices.Contains(c.Scopes, scope) }

// HasRole reports whether the token carries role.
func (c *Claims) HasRole(role string) bool { return slices.Contains(c.Roles, role) }

// HasPermission reports whether the token carries permission.
func (c *Claims) HasPermission(permission string) bool {
	return slices.Contains(c.Permissions, permission)
}

// Verifier validates Og-Auth access tokens. It is safe for concurrent use.
type Verifier struct {
	cfg    Config
	keys   *keySet
	rev    *revocations
	log    *slog.Logger
	now    func() time.Time
	cancel context.CancelFunc
	done   chan struct{}

	// verified caches tokens whose signature has already been checked, so
	// repeat requests skip the public-key operation. Expiry and revocation
	// are still evaluated on every call.
	mu       sync.RWMutex
	verified map[[32]byte]*Claims
}

// NewVerifier fetches the signing keys and, in strict mode, the current
// revocation list, then returns a ready Verifier. ctx bounds that startup
// work only. Call Close when done.
func NewVerifier(ctx context.Context, cfg Config) (*Verifier, error) {
	issuer, err := url.Parse(cfg.Issuer)
	if err != nil || issuer.Host == "" || (issuer.Scheme != "https" && issuer.Scheme != "http") {
		return nil, errors.New("ogauth: Config.Issuer must be the http(s) URL of your Og-Auth server")
	}
	cfg.Issuer = strings.TrimRight(cfg.Issuer, "/")
	if cfg.Audience == "" && !cfg.AnyAudience {
		return nil, errors.New("ogauth: Config.Audience (your app ID) is required; set AnyAudience to accept tokens for every app")
	}
	if cfg.Strict && cfg.APIKey == "" {
		return nil, errors.New("ogauth: strict mode needs Config.APIKey with the revocations:read scope")
	}
	if cfg.MaxStaleness <= 0 {
		cfg.MaxStaleness = 60 * time.Second
	}
	if cfg.Leeway < 0 {
		cfg.Leeway = 0
	} else if cfg.Leeway == 0 {
		cfg.Leeway = 5 * time.Second
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{}
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}

	v := &Verifier{
		cfg: cfg, log: cfg.Logger, now: time.Now, done: make(chan struct{}),
		keys:     &keySet{url: cfg.Issuer + "/.well-known/jwks.json", client: cfg.HTTPClient},
		verified: make(map[[32]byte]*Claims),
	}
	if err := v.keys.fetch(ctx); err != nil {
		return nil, err
	}
	bg, cancel := context.WithCancel(context.Background())
	v.cancel = cancel
	if cfg.Strict {
		v.rev = newRevocations(cfg, v.log)
		v.rev.keys = v.keys
		if err := v.rev.sync(ctx); err != nil && !cfg.FailOpen {
			cancel()
			return nil, fmt.Errorf("ogauth: initial revocation sync: %w", err)
		}
		go func() {
			defer close(v.done)
			v.rev.run(bg)
		}()
	} else {
		close(v.done)
	}
	return v, nil
}

// Close stops background work.
func (v *Verifier) Close() {
	v.cancel()
	<-v.done
}

type tokenHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

type tokenClaims struct {
	Iss      string          `json:"iss"`
	Sub      string          `json:"sub"`
	Aud      json.RawMessage `json:"aud"`
	Sid      string          `json:"sid"`
	Jti      string          `json:"jti"`
	Iat      float64         `json:"iat"`
	Exp      float64         `json:"exp"`
	AuthTime float64         `json:"auth_time"`
	AMR      []string        `json:"amr"`
	Roles    []string        `json:"roles"`
	Perms    []string        `json:"perms"`
	OrgID    string          `json:"org_id"`
	ACR      string          `json:"acr"`
	Pid      string          `json:"pid"`
	ClientID string          `json:"client_id"`
	Scope    string          `json:"scope"`
	Act      *struct {
		Sub string `json:"sub"`
	} `json:"act"`
}

func unix(f float64) time.Time { return time.Unix(int64(f), 0) }

// Verify validates token and returns its claims. On the hot path it makes
// no network calls.
func (v *Verifier) Verify(ctx context.Context, token string) (*Claims, error) {
	if len(token) == 0 || len(token) > maxTokenLen {
		return nil, ErrInvalidToken
	}
	sum := sha256.Sum256([]byte(token))
	v.mu.RLock()
	claims := v.verified[sum]
	v.mu.RUnlock()

	if claims == nil {
		var err error
		if claims, err = v.verifySignature(ctx, token); err != nil {
			return nil, err
		}
		v.mu.Lock()
		if len(v.verified) >= verifiedCacheSz {
			v.evictLocked()
		}
		v.verified[sum] = claims
		v.mu.Unlock()
	}

	now := v.now()
	if !now.Before(claims.ExpiresAt.Add(v.cfg.Leeway)) {
		return nil, ErrInvalidToken
	}
	if v.rev != nil {
		if err := v.rev.check(claims, now); err != nil {
			return nil, err
		}
	}
	if v.keys.isRevoked(claims.kid) {
		return nil, ErrRevoked
	}
	// Callers get their own copy; the cached value is never handed out.
	out := *claims
	out.AMR, out.Roles, out.Permissions = slices.Clone(claims.AMR), slices.Clone(claims.Roles), slices.Clone(claims.Permissions)
	return &out, nil
}

// evictLocked makes room in the verified-token cache: expired entries
// first, then everything. Callers hold v.mu.
func (v *Verifier) evictLocked() {
	now := v.now()
	for k, c := range v.verified {
		if !now.Before(c.ExpiresAt) {
			delete(v.verified, k)
		}
	}
	if len(v.verified) >= verifiedCacheSz {
		clear(v.verified)
	}
}

func (v *Verifier) verifySignature(ctx context.Context, token string) (*Claims, error) {
	headerB64, rest, ok := strings.Cut(token, ".")
	if !ok {
		return nil, ErrInvalidToken
	}
	payloadB64, sigB64, ok := strings.Cut(rest, ".")
	if !ok || strings.Contains(sigB64, ".") {
		return nil, ErrInvalidToken
	}
	headerRaw, err1 := base64.RawURLEncoding.DecodeString(headerB64)
	payloadRaw, err2 := base64.RawURLEncoding.DecodeString(payloadB64)
	sig, err3 := base64.RawURLEncoding.DecodeString(sigB64)
	if err1 != nil || err2 != nil || err3 != nil {
		return nil, ErrInvalidToken
	}
	var h tokenHeader
	if json.Unmarshal(headerRaw, &h) != nil || h.Typ != accessTokenType || h.Kid == "" {
		return nil, ErrInvalidToken
	}
	// The algorithm comes from the trusted key, never from the token alone:
	// the header must agree with the key, and only asymmetric algorithms
	// exist here, so "none" and HMAC confusion are impossible.
	key, ok := v.keys.get(ctx, h.Kid)
	if !ok || key.alg != h.Alg {
		return nil, ErrInvalidToken
	}
	signed := []byte(token[:len(headerB64)+1+len(payloadB64)])
	switch key.alg {
	case "EdDSA":
		if !ed25519.Verify(key.ed, signed, sig) {
			return nil, ErrInvalidToken
		}
	case "ES256":
		if len(sig) != 64 {
			return nil, ErrInvalidToken
		}
		digest := sha256.Sum256(signed)
		if !ecdsa.Verify(key.ec, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
			return nil, ErrInvalidToken
		}
	default:
		return nil, ErrInvalidToken
	}

	var c tokenClaims
	if json.Unmarshal(payloadRaw, &c) != nil {
		return nil, ErrInvalidToken
	}
	aud, ok := singleAudience(c.Aud)
	if !ok || c.Iss != v.cfg.Issuer || c.Sub == "" || c.Exp == 0 || c.Iat == 0 {
		return nil, ErrInvalidToken
	}
	// A user's token has a session; a machine token has a client and no
	// session. Anything else, or a machine token not asked for, is refused.
	switch {
	case c.Sid != "" && c.ClientID == "":
	case c.Sid == "" && c.ClientID != "" && c.ClientID == c.Sub && v.cfg.AcceptMachineTokens:
	default:
		return nil, ErrInvalidToken
	}
	if !v.cfg.AnyAudience && aud != v.cfg.Audience {
		return nil, ErrInvalidToken
	}
	// Og-Auth may stamp iat up to a second ahead (see the server's
	// revoke-all handling); anything further in the future is bogus.
	if unix(c.Iat).After(v.now().Add(v.cfg.Leeway + 2*time.Second)) {
		return nil, ErrInvalidToken
	}
	out := &Claims{
		Subject: c.Sub, Audience: aud, SessionID: c.Sid, ID: c.Jti,
		IssuedAt: unix(c.Iat), ExpiresAt: unix(c.Exp), AuthTime: unix(c.AuthTime),
		AMR: c.AMR, ACR: c.ACR, Roles: c.Roles, Permissions: c.Perms, OrgID: c.OrgID, ProjectID: c.Pid,
		ClientID: c.ClientID, Scopes: strings.Fields(c.Scope),
	}
	if c.Act != nil {
		out.ActorID = c.Act.Sub
	}
	// Remember which key signed it, so a revoked key can be honoured even
	// for tokens whose signature check is cached.
	out.kid = h.Kid
	out.payload = payloadRaw
	return out, nil
}

// singleAudience accepts "aud" as a string or a one-element array.
func singleAudience(raw json.RawMessage) (string, bool) {
	raw = bytes.TrimSpace(raw)
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return one, one != ""
	}
	var many []string
	if json.Unmarshal(raw, &many) == nil && len(many) == 1 {
		return many[0], many[0] != ""
	}
	return "", false
}
