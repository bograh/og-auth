// Package accesstoken issues and verifies the short-lived JWT access tokens
// described in PRD §6.3.
package accesstoken

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/google/uuid"

	"github.com/og-auth/og-auth/server/internal/keys"
)

// tokenType is the JOSE "typ" header (RFC 9068), which stops other JWTs
// signed by the same keys from being accepted as access tokens.
const tokenType = "at+jwt"

// iatLead is how far in the future a token's iat may be; see Verify.
const iatLead = time.Second

// ErrInvalid is returned for every verification failure, so callers cannot
// distinguish a bad signature from an expired or malformed token.
var ErrInvalid = errors.New("accesstoken: invalid token")

// allowedAlgs is the verification allowlist; "none" and HMAC are never accepted.
var allowedAlgs = []jose.SignatureAlgorithm{jose.EdDSA, jose.ES256}

// Claims are the access token claims.
type Claims struct {
	Subject   uuid.UUID // user ID
	Audience  uuid.UUID // app ID
	SessionID uuid.UUID
	ID        string
	IssuedAt  time.Time
	ExpiresAt time.Time
	AuthTime  time.Time
	AMR       []string
	// ACR is the assurance level: "aal2" when a second factor was used,
	// otherwise "aal1" (NIST SP 800-63B).
	ACR string
	// OrgID is the session's active organization, if any.
	OrgID *uuid.UUID
	// Roles and Permissions combine the user's global roles with their
	// role in OrgID.
	Roles       []string
	Permissions []string
	// ActorID is set when an operator is impersonating the user: the
	// operator's user ID (RFC 8693 "act" claim).
	ActorID *uuid.UUID
	// ProjectID is the project the session belongs to ("pid"). uuid.Nil in
	// tokens minted before multi-project tenancy.
	ProjectID uuid.UUID
	// Scope lists what a third-party relying party was granted (OIDC
	// provider mode), space-separated. Empty for first-party tokens.
	Scope string
	// Custom are extra top-level claims from the pre_token hook (SES-9).
	// They never replace the claims above: those are written last.
	Custom map[string]any
}

type actor struct {
	Sub string `json:"sub"`
}

type wireClaims struct {
	jwt.Claims
	SessionID string   `json:"sid"`
	AuthTime  int64    `json:"auth_time"`
	AMR       []string `json:"amr"`
	ACR       string   `json:"acr,omitempty"`
	OrgID     string   `json:"org_id,omitempty"`
	Roles     []string `json:"roles,omitempty"`
	Perms     []string `json:"perms,omitempty"`
	Act       *actor   `json:"act,omitempty"`
	ProjectID string   `json:"pid,omitempty"`
	Scope     string   `json:"scope,omitempty"`
}

// KeySource provides signing keys and public keys, by key ring.
type KeySource interface {
	SignerFor(ctx context.Context, ring uuid.UUID) (*keys.SigningKey, error)
	Lookup(ctx context.Context, kid string) (jose.JSONWebKey, uuid.UUID, bool, error)
}

// Issuers maps projects to their issuer and key ring (GAP-022). Without
// one, every project uses the deployment's issuer and the shared ring.
type Issuers interface {
	// IssuerFor is the issuer and ring a project's tokens are signed with.
	IssuerFor(ctx context.Context, project uuid.UUID) (issuer string, ring uuid.UUID)
	// RingIssuers are the issuers whose tokens ring's keys may sign: a
	// project's path issuer and, while it has one, its custom domain.
	RingIssuers(ctx context.Context, ring uuid.UUID) []string
}

// Service issues and verifies access tokens.
type Service struct {
	keys    KeySource
	issuer  string // the deployment's issuer, for the shared ring
	issuers Issuers
	now     func() time.Time
}

// New returns a Service for the deployment issuer. now defaults to time.Now.
func New(keySource KeySource, issuer string, now func() time.Time) *Service {
	if now == nil {
		now = time.Now
	}
	return &Service{keys: keySource, issuer: issuer, now: now}
}

// SetIssuers turns on per-project issuers. Call before serving.
func (s *Service) SetIssuers(i Issuers) { s.issuers = i }

// issuerFor returns the issuer and ring for a project's tokens.
func (s *Service) issuerFor(ctx context.Context, project uuid.UUID) (string, uuid.UUID) {
	if s.issuers == nil {
		return s.issuer, keys.Shared
	}
	return s.issuers.IssuerFor(ctx, project)
}

// ringIssuers returns the issuers ring's keys sign for.
func (s *Service) ringIssuers(ctx context.Context, ring uuid.UUID) []string {
	if ring == keys.Shared {
		return []string{s.issuer}
	}
	if s.issuers == nil {
		return nil
	}
	return s.issuers.RingIssuers(ctx, ring)
}

// newSigner returns a JOSE signer for the project's ring, and its issuer.
func (s *Service) newSigner(ctx context.Context, project uuid.UUID, typ string) (jose.Signer, string, error) {
	issuer, ring := s.issuerFor(ctx, project)
	key, err := s.keys.SignerFor(ctx, ring)
	if err != nil {
		return nil, "", err
	}
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.SignatureAlgorithm(key.Alg), Key: jose.JSONWebKey{Key: key.Signer, KeyID: key.KID}},
		(&jose.SignerOptions{}).WithType(jose.ContentType(typ)),
	)
	if err != nil {
		return nil, "", fmt.Errorf("accesstoken: signer: %w", err)
	}
	return signer, issuer, nil
}

// Issue signs an access token. c.ID is generated when empty.
func (s *Service) Issue(ctx context.Context, c Claims) (string, error) {
	signer, issuer, err := s.newSigner(ctx, c.ProjectID, tokenType)
	if err != nil {
		return "", err
	}
	if c.ID == "" {
		c.ID = uuid.NewString()
	}
	wc := wireClaims{
		Claims: jwt.Claims{
			Issuer:   issuer,
			Subject:  c.Subject.String(),
			Audience: jwt.Audience{c.Audience.String()},
			IssuedAt: jwt.NewNumericDate(c.IssuedAt),
			Expiry:   jwt.NewNumericDate(c.ExpiresAt),
			ID:       c.ID,
		},
		SessionID: c.SessionID.String(),
		AuthTime:  c.AuthTime.Unix(),
		AMR:       c.AMR,
		ACR:       c.ACR,
		Roles:     c.Roles,
		Perms:     c.Permissions,
	}
	if c.OrgID != nil {
		wc.OrgID = c.OrgID.String()
	}
	if c.ActorID != nil {
		wc.Act = &actor{Sub: c.ActorID.String()}
	}
	if c.ProjectID != uuid.Nil {
		wc.ProjectID = c.ProjectID.String()
	}
	wc.Scope = c.Scope
	b := jwt.Signed(signer)
	if len(c.Custom) > 0 {
		b = b.Claims(c.Custom)
	}
	token, err := b.Claims(wc).Serialize() // standard claims win over custom ones
	if err != nil {
		return "", fmt.Errorf("accesstoken: sign: %w", err)
	}
	return token, nil
}

// Verify checks the signature, type, issuer and expiry of token and returns
// its claims. It does not check revocation; callers on the Og-Auth server
// load the session for that.
func (s *Service) Verify(ctx context.Context, token string) (*Claims, error) {
	parsed, err := jwt.ParseSigned(token, allowedAlgs)
	if err != nil || len(parsed.Headers) != 1 {
		return nil, ErrInvalid
	}
	header := parsed.Headers[0]
	if typ, _ := header.ExtraHeaders[jose.HeaderType].(string); typ != tokenType || header.KeyID == "" {
		return nil, ErrInvalid
	}
	jwk, ring, found, err := s.keys.Lookup(ctx, header.KeyID)
	if err != nil {
		return nil, fmt.Errorf("accesstoken: load keys: %w", err)
	}
	if !found || jwk.Algorithm != header.Algorithm {
		return nil, ErrInvalid
	}
	// The key's ring fixes the issuer: a project's key never vouches for a
	// token claiming another issuer.
	allowed := s.ringIssuers(ctx, ring)
	var wc wireClaims
	if err := parsed.Claims(jwk.Key, &wc); err != nil {
		return nil, ErrInvalid
	}
	// Evaluate one second ahead with no leeway. After "revoke all sessions",
	// new tokens carry iat = tokens_valid_after, which is rounded up to the
	// next whole second (see service.issueTokens), so iat may lead the clock
	// by under a second. The cost is that tokens expire one second early.
	if err := wc.ValidateWithLeeway(jwt.Expected{Time: s.now().Add(iatLead)}, 0); err != nil {
		return nil, ErrInvalid
	}
	if wc.Expiry == nil || wc.IssuedAt == nil || len(wc.Audience) != 1 || !slices.Contains(allowed, wc.Issuer) {
		return nil, ErrInvalid
	}
	sub, err1 := uuid.Parse(wc.Subject)
	aud, err2 := uuid.Parse(wc.Audience[0])
	sid, err3 := uuid.Parse(wc.SessionID)
	if err1 != nil || err2 != nil || err3 != nil {
		return nil, ErrInvalid
	}
	out := &Claims{
		Subject: sub, Audience: aud, SessionID: sid, ID: wc.ID,
		IssuedAt: wc.IssuedAt.Time(), ExpiresAt: wc.Expiry.Time(),
		AuthTime: time.Unix(wc.AuthTime, 0), AMR: wc.AMR, ACR: wc.ACR,
		Roles: wc.Roles, Permissions: wc.Perms,
	}
	if wc.OrgID != "" {
		org, err := uuid.Parse(wc.OrgID)
		if err != nil {
			return nil, ErrInvalid
		}
		out.OrgID = &org
	}
	if wc.Act != nil {
		act, err := uuid.Parse(wc.Act.Sub)
		if err != nil {
			return nil, ErrInvalid
		}
		out.ActorID = &act
	}
	if wc.ProjectID != "" {
		pid, err := uuid.Parse(wc.ProjectID)
		if err != nil {
			return nil, ErrInvalid
		}
		out.ProjectID = pid
	}
	// And a project's ring signs only that project's tokens.
	if ring != keys.Shared && out.ProjectID != ring {
		return nil, ErrInvalid
	}
	out.Scope = wc.Scope
	return out, nil
}

// IDToken is an OpenID Connect ID token (OIDC Core §2). Extra holds the
// profile and email claims the granted scopes allow.
type IDToken struct {
	Subject   uuid.UUID
	Audience  uuid.UUID // the relying party's client ID
	SessionID uuid.UUID
	IssuedAt  time.Time
	ExpiresAt time.Time
	AuthTime  time.Time
	Nonce     string
	AMR       []string
	ACR       string
	// ProjectID picks the issuer and key ring.
	ProjectID uuid.UUID
	Extra     map[string]any
}

// IssueIDToken signs an ID token. Its typ is "JWT", so Verify, which only
// accepts "at+jwt", never mistakes one for an access token.
func (s *Service) IssueIDToken(ctx context.Context, t IDToken) (string, error) {
	signer, issuer, err := s.newSigner(ctx, t.ProjectID, "JWT")
	if err != nil {
		return "", err
	}
	claims := map[string]any{}
	for k, v := range t.Extra {
		claims[k] = v
	}
	claims["iss"] = issuer
	claims["sub"] = t.Subject.String()
	claims["aud"] = t.Audience.String()
	claims["iat"] = t.IssuedAt.Unix()
	claims["exp"] = t.ExpiresAt.Unix()
	claims["auth_time"] = t.AuthTime.Unix()
	claims["sid"] = t.SessionID.String()
	if t.Nonce != "" {
		claims["nonce"] = t.Nonce
	}
	if len(t.AMR) > 0 {
		claims["amr"] = t.AMR
	}
	if t.ACR != "" {
		claims["acr"] = t.ACR
	}
	token, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		return "", fmt.Errorf("accesstoken: sign id token: %w", err)
	}
	return token, nil
}

// MachineClaims are the claims of a client credentials token (M2M-2): a
// machine client acting for itself, with no user and no session.
type MachineClaims struct {
	ClientID  uuid.UUID
	Audience  string
	Scope     string
	ProjectID uuid.UUID
	IssuedAt  time.Time
	ExpiresAt time.Time
}

// IssueMachine signs a client credentials access token. It is an at+jwt
// like a user's, but has no sid: Verify, and the SDK verifiers unless told
// to accept machine tokens, refuse it, so it can never pass for a user.
func (s *Service) IssueMachine(ctx context.Context, c MachineClaims) (string, error) {
	signer, issuer, err := s.newSigner(ctx, c.ProjectID, tokenType)
	if err != nil {
		return "", err
	}
	claims := map[string]any{
		"iss": issuer, "sub": c.ClientID.String(), "aud": c.Audience, "client_id": c.ClientID.String(),
		"iat": c.IssuedAt.Unix(), "exp": c.ExpiresAt.Unix(), "jti": uuid.NewString(), "pid": c.ProjectID.String(),
	}
	if c.Scope != "" {
		claims["scope"] = c.Scope
	}
	token, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		return "", fmt.Errorf("accesstoken: sign machine token: %w", err)
	}
	return token, nil
}

// SigningAlg is the algorithm tokens are currently signed with, for the
// discovery document.
func (s *Service) SigningAlg(ctx context.Context, project uuid.UUID) (string, error) {
	_, ring := s.issuerFor(ctx, project)
	key, err := s.keys.SignerFor(ctx, ring)
	if err != nil {
		return "", err
	}
	return key.Alg, nil
}

// IDTokenHint is what an ID token tells the logout endpoint.
type IDTokenHint struct {
	Subject   string
	Audience  uuid.UUID
	SessionID uuid.UUID
	ProjectID uuid.UUID
}

// maxHintAge bounds how old an id_token_hint may be. Expired hints are
// accepted (logout often comes long after sign-in), ancient ones are not.
const maxHintAge = 90 * 24 * time.Hour

// VerifyIDTokenHint checks an ID token this server issued, for
// RP-initiated logout: signature, type, issuer and age. Its expiry is not
// checked: OpenID Connect RP-Initiated Logout allows expired hints.
func (s *Service) VerifyIDTokenHint(ctx context.Context, token string) (*IDTokenHint, error) {
	parsed, err := jwt.ParseSigned(token, allowedAlgs)
	if err != nil || len(parsed.Headers) != 1 {
		return nil, ErrInvalid
	}
	header := parsed.Headers[0]
	if typ, _ := header.ExtraHeaders[jose.HeaderType].(string); typ != "JWT" || header.KeyID == "" {
		return nil, ErrInvalid
	}
	jwk, ring, found, err := s.keys.Lookup(ctx, header.KeyID)
	if err != nil {
		return nil, fmt.Errorf("accesstoken: load keys: %w", err)
	}
	if !found || jwk.Algorithm != header.Algorithm {
		return nil, ErrInvalid
	}
	var c struct {
		jwt.Claims
		SessionID string `json:"sid"`
	}
	if err := parsed.Claims(jwk.Key, &c); err != nil {
		return nil, ErrInvalid
	}
	if !slices.Contains(s.ringIssuers(ctx, ring), c.Issuer) || c.IssuedAt == nil || s.now().Sub(c.IssuedAt.Time()) > maxHintAge || len(c.Audience) != 1 {
		return nil, ErrInvalid
	}
	aud, err1 := uuid.Parse(c.Audience[0])
	sid, err2 := uuid.Parse(c.SessionID)
	if err1 != nil || err2 != nil {
		return nil, ErrInvalid
	}
	out := &IDTokenHint{Subject: c.Subject, Audience: aud, SessionID: sid}
	if ring != keys.Shared {
		out.ProjectID = ring
	}
	return out, nil
}

// LogoutToken is an OpenID Connect Back-Channel Logout token.
type LogoutToken struct {
	Subject   string
	Audience  uuid.UUID
	SessionID uuid.UUID
	ProjectID uuid.UUID
}

// IssueLogoutToken signs a logout token (OIDC Back-Channel Logout §2.4):
// typ logout+jwt, the back-channel logout event, and no nonce.
func (s *Service) IssueLogoutToken(ctx context.Context, t LogoutToken) (string, error) {
	signer, issuer, err := s.newSigner(ctx, t.ProjectID, "logout+jwt")
	if err != nil {
		return "", err
	}
	now := s.now()
	claims := map[string]any{
		"iss": issuer, "sub": t.Subject, "aud": t.Audience.String(), "iat": now.Unix(), "exp": now.Add(2 * time.Minute).Unix(),
		"jti": uuid.NewString(), "sid": t.SessionID.String(),
		"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}},
	}
	token, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		return "", fmt.Errorf("accesstoken: sign logout token: %w", err)
	}
	return token, nil
}
