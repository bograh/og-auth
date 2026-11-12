package service

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/og-auth/og-auth/server/internal/accesstoken"
	"github.com/og-auth/og-auth/server/internal/db/dbgen"
	"github.com/og-auth/og-auth/server/internal/secrettoken"
)

// Og-Auth as an OpenID Connect provider (AUTH-13): third-party relying
// parties sign their users in with "Sign in with <your product>".
//
// The flow is the authorization code grant with PKCE (S256, required for
// every client, as OAuth 2.1 does):
//
//  1. The relying party sends the browser to /oauth2/authorize.
//  2. Og-Auth stores the request and sends the browser to the project's
//     portal app (a first-party app built with the SDK components) with
//     og_action=authorize. There the user signs in, with every method the
//     project supports, and consents.
//  3. The portal records the decision; the browser returns to the relying
//     party with a one-time code.
//  4. The relying party exchanges the code at /oauth2/token for an ID token,
//     an access token and, with offline_access, a refresh token.
//
// Tokens issued to a relying party belong to a delegated session (one with
// scopes). They open /oauth2/userinfo and nothing else: the user API refuses
// them, so a relying party can never change a user's password or email.

const (
	appTypeOIDC = "oidc"
	appTypeM2M  = "m2m"
)

// The scopes a relying party may request (OIDC Core §5.4).
const (
	ScopeOpenID  = "openid"
	ScopeProfile = "profile"
	ScopeEmail   = "email"
	ScopeOffline = "offline_access"
)

const (
	authRequestTTL = 10 * time.Minute
	authCodeTTL    = time.Minute
)

// SupportedScopes are the scopes a relying party may request.
var SupportedScopes = []string{ScopeOpenID, ScopeProfile, ScopeEmail, ScopeOffline}

var (
	pkceRE     = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)
	challengRE = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`) // base64url SHA-256, no padding

	errOIDCUnavailable = newError(http.StatusServiceUnavailable, "oidc_unavailable", "Sign-in for other apps is temporarily unavailable. Try again shortly.")
	// errUnknownClient and errBadClientRedirect are shown to the user, never
	// redirected: the redirect URI cannot be trusted (RFC 6749 §4.1.2.1).
	errUnknownClient     = newError(http.StatusBadRequest, "unknown_client", "This app is not registered to sign in with this service.")
	errBadClientRedirect = newError(http.StatusBadRequest, "invalid_redirect_uri", "This app’s return address is not registered.")
	errAuthRequestGone   = newError(http.StatusNotFound, "authorization_request_expired", "This sign-in request has expired. Go back to the app and try again.")

	// ErrDelegatedToken refuses a relying party's access token outside
	// userinfo.
	ErrDelegatedToken = newError(http.StatusForbidden, "delegated_token", "This token was issued to another app and only works at the userinfo endpoint.")
)

// OAuthError is an RFC 6749 §5.2 error from the token, userinfo or revoke
// endpoints. Status is the HTTP status to answer with.
type OAuthError struct {
	Status      int
	Code        string
	Description string
}

func (e *OAuthError) Error() string { return e.Code }

func oauthErr(status int, code, desc string) *OAuthError {
	return &OAuthError{Status: status, Code: code, Description: desc}
}

var (
	errInvalidGrant  = oauthErr(http.StatusBadRequest, "invalid_grant", "The code or refresh token is invalid, expired or was issued to another client.")
	errInvalidClient = oauthErr(http.StatusUnauthorized, "invalid_client", "Client authentication failed.")
)

// AuthorizeParams is an authorization request (OIDC Core §3.1.2.1).
type AuthorizeParams struct {
	ResponseType, ClientID, RedirectURI, Scope, State, Nonce string
	CodeChallenge, CodeChallengeMethod, Prompt, MaxAge       string
	// RequestURI refers to a pushed authorization request (RFC 9126);
	// its parameters replace the others.
	RequestURI string `json:"-"`
}

// authRequest is a validated authorization request waiting for the user.
type authRequest struct {
	ProjectID   uuid.UUID `json:"p"`
	ClientID    uuid.UUID `json:"c"`
	RedirectURI string    `json:"r"`
	Scopes      []string  `json:"s"`
	State       string    `json:"st,omitempty"`
	Nonce       string    `json:"n,omitempty"`
	Challenge   string    `json:"cc"`
	Prompt      []string  `json:"pr,omitempty"`
	MaxAge      *int      `json:"ma,omitempty"`
	CreatedAt   time.Time `json:"t"`
}

// authCode is what a one-time code stands for.
type authCode struct {
	Request  authRequest `json:"q"`
	UserID   uuid.UUID   `json:"u"`
	AuthTime time.Time   `json:"at"`
	AMR      []string    `json:"amr"`
}

func authRequestKey(id string) string {
	return "oidc:req:" + base64.RawURLEncoding.EncodeToString(secrettoken.Hash(id))
}
func authCodeKey(code string) string {
	return "oidc:code:" + base64.RawURLEncoding.EncodeToString(secrettoken.Hash(code))
}

// redirectWithParams appends params to a registered redirect URI.
func redirectWithParams(base string, params map[string]string) string {
	u, err := url.Parse(base)
	if err != nil {
		return base
	}
	q := u.Query()
	for k, v := range params {
		if v != "" {
			q.Set(k, v)
		}
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// Authorize validates an authorization request and returns where to send
// the browser: the project's portal, or back to the client with an error.
// An unknown client or unregistered redirect URI is an *Error to display.
func (s *Service) Authorize(ctx context.Context, meta RequestMeta, p AuthorizeParams) (string, error) {
	if err := s.allowIP(ctx, "oauth2:authorize", meta, 60); err != nil {
		return "", err
	}
	if s.Redis == nil {
		return "", errOIDCUnavailable
	}
	if p.RequestURI != "" {
		pushed, err := s.takePushedRequest(ctx, p.RequestURI)
		if err != nil || pushed.ClientID != p.ClientID {
			return "", errBadPushedRequest
		}
		p = *pushed
	}
	clientID, err := uuid.Parse(p.ClientID)
	if err != nil {
		return "", errUnknownClient
	}
	client, err := s.q.GetApp(ctx, clientID)
	if notFound(err) || (err == nil && client.Type != appTypeOIDC) {
		return "", errUnknownClient
	} else if err != nil {
		return "", fmt.Errorf("service: load client: %w", err)
	}
	if !slices.Contains(client.RedirectUris, p.RedirectURI) {
		return "", errBadClientRedirect
	}
	ctx = WithProject(ctx, client.ProjectID)
	if err := s.checkProjectActive(ctx, s.q, client.ProjectID); err != nil {
		return "", err
	}
	fail := func(code, desc string) (string, error) {
		return redirectWithParams(p.RedirectURI, map[string]string{
			"error": code, "error_description": desc, "state": p.State, "iss": s.issuer(ctx),
		}), nil
	}

	scopes, prompt, maxAge, code, desc := checkAuthorizeParams(p)
	if code != "" {
		return fail(code, desc)
	}
	silent := slices.Contains(prompt, "none")
	portal, err := s.portalApp(ctx, client.ProjectID)
	if err != nil {
		return fail("temporarily_unavailable", "This service has no sign-in page configured for other apps.")
	}

	id, _ := secrettoken.NewOpaque()
	raw, _ := json.Marshal(authRequest{
		ProjectID: client.ProjectID, ClientID: client.ID, RedirectURI: p.RedirectURI, Scopes: scopes,
		State: p.State, Nonce: p.Nonce, Challenge: p.CodeChallenge, Prompt: prompt, MaxAge: maxAge, CreatedAt: s.now(),
	})
	if err := s.Redis.Set(ctx, authRequestKey(id), raw, authRequestTTL).Err(); err != nil {
		s.Logger.ErrorContext(ctx, "authorization request could not be stored", "err", err)
		return fail("temporarily_unavailable", "Try again shortly.")
	}
	params := map[string]string{"og_action": "authorize", "og_token": id}
	if silent {
		// Silent sign-in (prompt=none): the portal answers from its own
		// session without showing anything, or returns an error.
		params["og_prompt"] = "none"
	}
	return redirectWithParams(*portal.AppUrl, params), nil
}

// silent reports whether the client asked for no interaction.
func (r authRequest) silent() bool { return slices.Contains(r.Prompt, "none") }

// silentError ends a prompt=none request that would need interaction:
// the client gets an error to start an interactive sign-in with.
func (s *Service) silentError(ctx context.Context, id string, req authRequest, code string) (string, error) {
	if n, err := s.Redis.Del(ctx, authRequestKey(id)).Result(); err != nil || n == 0 {
		return "", errAuthRequestGone
	}
	return redirectWithParams(req.RedirectURI, map[string]string{"error": code, "state": req.State, "iss": s.issuer(WithProject(ctx, req.ProjectID))}), nil
}

// FailSilentAuthorization answers a prompt=none request for a portal page
// that has no signed-in user: login_required. It needs no session (there
// is none), only the unguessable request ID, and only works for silent
// requests, so it can't be used to cancel someone's interactive sign-in.
func (s *Service) FailSilentAuthorization(ctx context.Context, meta RequestMeta, id string) (string, error) {
	if err := s.allowIP(ctx, "oauth2:silent", meta, 60); err != nil {
		return "", err
	}
	if s.Redis == nil {
		return "", errOIDCUnavailable
	}
	var req authRequest
	if id == "" || len(id) > 512 {
		return "", errAuthRequestGone
	}
	raw, err := s.Redis.Get(ctx, authRequestKey(id)).Bytes()
	if err != nil || json.Unmarshal(raw, &req) != nil || !req.silent() {
		return "", errAuthRequestGone
	}
	return s.silentError(ctx, id, req, "login_required")
}

// parseScopes splits and checks a scope parameter. Order is kept, duplicates
// dropped.
func parseScopes(raw string) ([]string, bool) {
	var out []string
	for _, sc := range strings.Fields(raw) {
		if !slices.Contains(SupportedScopes, sc) {
			return nil, false
		}
		if !slices.Contains(out, sc) {
			out = append(out, sc)
		}
	}
	return out, len(out) > 0
}

// portalApp returns the project's portal app, which must have an app URL.
func (s *Service) portalApp(ctx context.Context, project uuid.UUID) (dbgen.App, error) {
	proj, err := s.q.GetProject(ctx, project)
	if err != nil {
		return dbgen.App{}, fmt.Errorf("service: load project: %w", err)
	}
	if proj.PortalAppID == nil {
		return dbgen.App{}, ErrNotFound
	}
	app, err := s.q.GetProjectApp(ctx, dbgen.GetProjectAppParams{ID: *proj.PortalAppID, ProjectID: project})
	if err != nil {
		return dbgen.App{}, fmt.Errorf("service: load portal app: %w", err)
	}
	if app.AppUrl == nil || *app.AppUrl == "" {
		return dbgen.App{}, ErrNotFound
	}
	return app, nil
}

// AuthorizationRequest is what the portal shows the user.
type AuthorizationRequest struct {
	ClientID   uuid.UUID
	ClientName string
	// Scopes are those requested; NewScopes those not yet consented to.
	Scopes, NewScopes []string
	// ConsentRequired is false when the user already granted every scope
	// and the client did not ask to prompt again: the portal may approve
	// straight away.
	ConsentRequired bool
	// MFARequired means the client's MFA policy (AUTH-11) applies and this
	// session is not two-step verified: the user must turn it on first.
	MFARequired bool
	// ReauthRequired means the user must sign in again first (prompt=login
	// or max_age).
	ReauthRequired bool
}

func (s *Service) loadAuthRequest(ctx context.Context, p *Principal, id string) (authRequest, dbgen.App, error) {
	var req authRequest
	if s.Redis == nil {
		return req, dbgen.App{}, errOIDCUnavailable
	}
	if id == "" || len(id) > 512 {
		return req, dbgen.App{}, errAuthRequestGone
	}
	raw, err := s.Redis.Get(ctx, authRequestKey(id)).Bytes()
	if err != nil || json.Unmarshal(raw, &req) != nil {
		return req, dbgen.App{}, errAuthRequestGone
	}
	// The user signs in to the project the client belongs to, through its
	// portal: anything else is someone else's request.
	if req.ProjectID != p.Session.ProjectID {
		return req, dbgen.App{}, errAuthRequestGone
	}
	if portal, err := s.portalApp(ctx, req.ProjectID); err != nil || portal.ID != p.Session.AppID {
		return req, dbgen.App{}, errAuthRequestGone
	}
	client, err := s.q.GetProjectApp(ctx, dbgen.GetProjectAppParams{ID: req.ClientID, ProjectID: req.ProjectID})
	if err != nil {
		return req, dbgen.App{}, errAuthRequestGone
	}
	return req, client, nil
}

var errClientNeedsMFA = newError(http.StatusForbidden, "mfa_required",
	"This app requires two-step verification. Turn it on in your account, then try again.")

// clientNeedsMFA reports whether the relying party's MFA policy applies to
// the user and the portal session is not two-step verified. The code would
// copy the session's amr, so the relying party's session would not be either.
func (s *Service) clientNeedsMFA(ctx context.Context, p *Principal, client dbgen.App) (bool, error) {
	if p.HasMFA() {
		return false, nil
	}
	return s.mfaRequired(ctx, s.q, p.User, client)
}

func (s *Service) reauthNeeded(req authRequest, p *Principal) bool {
	if slices.Contains(req.Prompt, "login") && p.Session.AuthTime.Before(req.CreatedAt) {
		return true
	}
	return req.MaxAge != nil && s.now().Sub(p.Session.AuthTime) > time.Duration(*req.MaxAge)*time.Second
}

// GetAuthorizationRequest describes a pending request to the signed-in user.
func (s *Service) GetAuthorizationRequest(ctx context.Context, p *Principal, id string) (*AuthorizationRequest, error) {
	req, client, err := s.loadAuthRequest(ctx, p, id)
	if err != nil {
		return nil, err
	}
	out := &AuthorizationRequest{ClientID: client.ID, ClientName: client.Name, Scopes: req.Scopes, ReauthRequired: s.reauthNeeded(req, p)}
	if out.MFARequired, err = s.clientNeedsMFA(ctx, p, client); err != nil {
		return nil, err
	}
	granted := []string{}
	if c, err := s.q.GetOAuthConsent(ctx, dbgen.GetOAuthConsentParams{UserID: p.User.ID, AppID: client.ID}); err == nil {
		granted = c.Scopes
	}
	for _, sc := range req.Scopes {
		if !slices.Contains(granted, sc) {
			out.NewScopes = append(out.NewScopes, sc)
		}
	}
	out.ConsentRequired = len(out.NewScopes) > 0 || slices.Contains(req.Prompt, "consent")
	return out, nil
}

// DecideAuthorization records the user's answer and returns where to send
// the browser: the client's redirect URI with a code, or with access_denied.
func (s *Service) DecideAuthorization(ctx context.Context, meta RequestMeta, p *Principal, id string, approve bool) (string, error) {
	req, client, err := s.loadAuthRequest(ctx, p, id)
	if err != nil {
		return "", err
	}
	if approve && req.silent() {
		// Nothing may be shown: anything that would need the user is an
		// error for the client instead (OIDC Core §3.1.2.6).
		if s.reauthNeeded(req, p) {
			return s.silentError(ctx, id, req, "login_required")
		}
		if need, err := s.clientNeedsMFA(ctx, p, client); err != nil {
			return "", err
		} else if need {
			return s.silentError(ctx, id, req, "interaction_required")
		}
		if c, err := s.q.GetOAuthConsent(ctx, dbgen.GetOAuthConsentParams{UserID: p.User.ID, AppID: client.ID}); err != nil || !subset(req.Scopes, c.Scopes) {
			return s.silentError(ctx, id, req, "consent_required")
		}
	}
	if approve && s.reauthNeeded(req, p) {
		return "", ErrReauthRequired
	}
	if approve {
		if need, err := s.clientNeedsMFA(ctx, p, client); err != nil {
			return "", err
		} else if need {
			return "", errClientNeedsMFA
		}
	}
	// Single use from here on.
	if n, err := s.Redis.Del(ctx, authRequestKey(id)).Result(); err != nil || n == 0 {
		return "", errAuthRequestGone
	}
	iss := s.issuer(ctx)
	if !approve {
		s.audit(ctx, meta, auditEntry{Actor: userActor(p.User.ID), Action: "oauth.consent_denied", TargetType: "app", TargetID: client.ID.String()})
		return redirectWithParams(req.RedirectURI, map[string]string{"error": "access_denied", "state": req.State, "iss": iss}), nil
	}
	if err := s.q.UpsertOAuthConsent(ctx, dbgen.UpsertOAuthConsentParams{
		ProjectID: req.ProjectID, UserID: p.User.ID, AppID: client.ID, Scopes: req.Scopes, Now: s.now(),
	}); err != nil {
		return "", fmt.Errorf("service: store consent: %w", err)
	}
	code, _ := secrettoken.NewOpaque()
	raw, _ := json.Marshal(authCode{Request: req, UserID: p.User.ID, AuthTime: p.Session.AuthTime, AMR: p.Session.Amr})
	if err := s.Redis.Set(ctx, authCodeKey(code), raw, authCodeTTL).Err(); err != nil {
		return "", errOIDCUnavailable
	}
	s.audit(ctx, meta, auditEntry{Actor: userActor(p.User.ID), Action: "oauth.consent_granted", TargetType: "app", TargetID: client.ID.String(),
		Details: map[string]any{"scopes": req.Scopes}})
	// RFC 9207: iss lets the client tell which provider answered.
	return redirectWithParams(req.RedirectURI, map[string]string{"code": code, "state": req.State, "iss": iss}), nil
}

// TokenRequest is a request to /oauth2/token. Client credentials come from
// HTTP Basic or the form; the handler fills both into ClientID and
// ClientSecret.
type TokenRequest struct {
	GrantType, Code, RedirectURI, CodeVerifier, RefreshToken, Scope string
	ClientID, ClientSecret                                          string
}

// TokenResponse is an RFC 6749 §5.1 / OIDC Core §3.1.3.3 token response.
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	IDToken      string `json:"id_token,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope"`
}

// authenticateClient checks a relying party's credentials. Confidential
// clients must present their secret; public clients must not have one to
// present (PKCE protects their codes instead).
func (s *Service) authenticateClient(ctx context.Context, id, secret string) (dbgen.App, error) {
	clientID, err := uuid.Parse(id)
	if err != nil {
		return dbgen.App{}, errInvalidClient
	}
	client, err := s.q.GetApp(ctx, clientID)
	if err != nil || (client.Type != appTypeOIDC && client.Type != appTypeM2M) {
		return dbgen.App{}, errInvalidClient
	}
	// Machine clients are always confidential: no secret, no tokens.
	if client.Type == appTypeM2M && client.ClientSecretHash == nil {
		return dbgen.App{}, errInvalidClient
	}
	if client.ClientSecretHash != nil {
		if secret == "" || !secrettoken.Equal(secrettoken.Hash(secret), client.ClientSecretHash) {
			return dbgen.App{}, errInvalidClient
		}
	} else if secret != "" {
		return dbgen.App{}, errInvalidClient
	}
	return client, nil
}

// Token implements the authorization_code and refresh_token grants.
func (s *Service) Token(ctx context.Context, meta RequestMeta, r TokenRequest) (*TokenResponse, error) {
	if err := s.allowIP(ctx, "oauth2:token", meta, 120); err != nil {
		return nil, err
	}
	client, err := s.authenticateClient(ctx, r.ClientID, r.ClientSecret)
	if err != nil {
		return nil, err
	}
	ctx = WithProject(ctx, client.ProjectID)
	if err := s.checkProjectActive(ctx, s.q, client.ProjectID); errors.Is(err, errProjectSuspended) {
		return nil, oauthErr(http.StatusForbidden, "project_suspended", errProjectSuspended.Detail)
	} else if err != nil {
		return nil, err
	}
	if client.Type == appTypeM2M {
		if r.GrantType != "client_credentials" {
			return nil, oauthErr(http.StatusBadRequest, "unauthorized_client", "Machine clients use the client_credentials grant only.")
		}
		return s.clientCredentials(ctx, meta, client, r.Scope)
	}
	switch r.GrantType {
	case "authorization_code":
		return s.exchangeCode(ctx, meta, client, r)
	case "refresh_token":
		return s.refreshDelegated(ctx, meta, client, r.RefreshToken)
	}
	return nil, oauthErr(http.StatusBadRequest, "unsupported_grant_type", "Supported grants: authorization_code, refresh_token.")
}

func (s *Service) exchangeCode(ctx context.Context, meta RequestMeta, client dbgen.App, r TokenRequest) (*TokenResponse, error) {
	if s.Redis == nil {
		return nil, oauthErr(http.StatusServiceUnavailable, "temporarily_unavailable", "Try again shortly.")
	}
	if r.Code == "" || len(r.Code) > 512 {
		return nil, errInvalidGrant
	}
	raw, err := s.Redis.GetDel(ctx, authCodeKey(r.Code)).Bytes() // single use
	if err != nil {
		return nil, errInvalidGrant
	}
	var code authCode
	if json.Unmarshal(raw, &code) != nil || code.Request.ClientID != client.ID || code.Request.RedirectURI != r.RedirectURI {
		return nil, errInvalidGrant
	}
	if !pkceRE.MatchString(r.CodeVerifier) {
		return nil, errInvalidGrant
	}
	sum := sha256.Sum256([]byte(r.CodeVerifier))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != code.Request.Challenge {
		return nil, errInvalidGrant
	}

	var out *TokenResponse
	err = s.inTx(ctx, func(t *txScope) error {
		user, err := t.q.GetUser(ctx, dbgen.GetUserParams{ID: code.UserID, ProjectID: client.ProjectID})
		if err != nil || user.Status != statusActive {
			return errInvalidGrant
		}
		now := s.now()
		lt := s.lifetimesFor(ctx, client)
		expires := now.Add(lt.absolute)
		authTime := code.AuthTime
		if err := s.enforceSessionLimit(ctx, t, meta, user, client); err != nil {
			return err
		}
		session, err := t.q.CreateSession(ctx, dbgen.CreateSessionParams{
			ProjectID: client.ProjectID, ID: newID(), UserID: user.ID, AppID: client.ID, Amr: code.AMR,
			Ip: meta.ipPtr(), UserAgent: meta.uaPtr(), DeviceLabel: strPtr(client.Name), AuthTime: &authTime, Geo: s.geoJSON(meta),
			Now: now, ExpiresAt: expires, IdleExpiresAt: minTime(now.Add(lt.idle), expires), Scopes: code.Request.Scopes,
		})
		if err != nil {
			return fmt.Errorf("service: create delegated session: %w", err)
		}
		out, err = s.delegatedTokens(ctx, t, user, client, session, code.Request.Nonce)
		if err != nil {
			return err
		}
		t.emit(ctx, EventSessionCreated, map[string]any{"session_id": session.ID, "user_id": user.ID, "app_id": client.ID,
			"amr": code.AMR, "scopes": code.Request.Scopes})
		t.onCommit(func(ctx context.Context) {
			s.audit(ctx, meta, auditEntry{Actor: userActor(user.ID), Action: "oauth.tokens_issued", TargetType: "session",
				TargetID: session.ID.String(), Details: map[string]any{"app_id": client.ID, "scopes": code.Request.Scopes}})
		})
		return nil
	})
	var oe *OAuthError
	if errors.As(err, &oe) {
		return nil, oe
	}
	return out, err
}

// delegatedTokens issues a relying party's tokens for session: an access
// token, an ID token, and a refresh token when offline_access was granted.
func (s *Service) delegatedTokens(ctx context.Context, t *txScope, user dbgen.User, client dbgen.App, session dbgen.Session, nonce string) (*TokenResponse, error) {
	out := &TokenResponse{TokenType: "Bearer", Scope: strings.Join(session.Scopes, " ")}
	if slices.Contains(session.Scopes, ScopeOffline) {
		tokens, err := s.issueTokens(ctx, t, user, client, session, newID(), nil)
		if err != nil {
			return nil, err
		}
		out.AccessToken, out.ExpiresIn, out.RefreshToken = tokens.AccessToken, tokens.ExpiresIn, tokens.RefreshToken
	} else {
		access, expiresIn, err := s.signAccess(ctx, t, user, client, session)
		if err != nil {
			return nil, err
		}
		out.AccessToken, out.ExpiresIn = access, expiresIn
	}
	id, err := s.idToken(ctx, user, client, session, nonce, out.ExpiresIn)
	if err != nil {
		return nil, err
	}
	out.IDToken = id
	return out, nil
}

func (s *Service) idToken(ctx context.Context, user dbgen.User, client dbgen.App, session dbgen.Session, nonce string, ttl int) (string, error) {
	now := s.now()
	acr := "aal1"
	if slices.Contains(session.Amr, amrMFA) {
		acr = "aal2"
	}
	return s.Tokens.IssueIDToken(ctx, accesstoken.IDToken{
		Subject: s.subjectFor(client, session, user.ID), Audience: client.ID, SessionID: session.ID, IssuedAt: now,
		ExpiresAt: now.Add(time.Duration(ttl) * time.Second), AuthTime: session.AuthTime, Nonce: nonce,
		AMR: session.Amr, ACR: acr, ProjectID: client.ProjectID, Extra: userClaims(user, session.Scopes),
	})
}

// userClaims are the standard claims the granted scopes allow (OIDC Core
// §5.4). Metadata never leaves: a relying party gets profile basics only.
func userClaims(u dbgen.User, scopes []string) map[string]any {
	out := map[string]any{}
	if slices.Contains(scopes, ScopeEmail) {
		out["email"] = u.Email
		out["email_verified"] = u.EmailVerifiedAt != nil
	}
	if slices.Contains(scopes, ScopeProfile) {
		if u.DisplayName != nil {
			out["name"] = *u.DisplayName
		}
		if u.AvatarUrl != nil {
			out["picture"] = *u.AvatarUrl
		}
		if u.Locale != nil {
			out["locale"] = *u.Locale
		}
		out["updated_at"] = u.UpdatedAt.Unix()
	}
	return out
}

// refreshDelegated rotates a relying party's refresh token. The token must
// belong to this client's delegated session; that is checked before
// rotation, so presenting another client's token changes nothing.
func (s *Service) refreshDelegated(ctx context.Context, meta RequestMeta, client dbgen.App, raw string) (*TokenResponse, error) {
	id, _, ok := secrettoken.ParseRefresh(raw)
	if !ok {
		return nil, errInvalidGrant
	}
	rt, err := s.q.GetRefreshToken(ctx, id)
	if err != nil {
		return nil, errInvalidGrant
	}
	session, err := s.q.GetProjectSession(ctx, dbgen.GetProjectSessionParams{ID: rt.SessionID, ProjectID: client.ProjectID})
	if err != nil || session.AppID != client.ID || session.Scopes == nil {
		return nil, errInvalidGrant
	}
	tokens, err := s.Refresh(ctx, meta, raw)
	if err != nil {
		var se *Error
		if errors.As(err, &se) {
			return nil, errInvalidGrant
		}
		return nil, err
	}
	session, err = s.q.GetSession(ctx, tokens.SessionID)
	if err != nil {
		return nil, fmt.Errorf("service: load session: %w", err)
	}
	user, err := s.q.GetUser(ctx, dbgen.GetUserParams{ID: session.UserID, ProjectID: client.ProjectID})
	if err != nil {
		return nil, errInvalidGrant
	}
	idt, err := s.idToken(ctx, user, client, session, "", tokens.ExpiresIn)
	if err != nil {
		return nil, err
	}
	return &TokenResponse{
		AccessToken: tokens.AccessToken, TokenType: "Bearer", ExpiresIn: tokens.ExpiresIn,
		RefreshToken: tokens.RefreshToken, IDToken: idt, Scope: strings.Join(session.Scopes, " "),
	}, nil
}

// UserInfo answers /oauth2/userinfo for a relying party's access token.
func (s *Service) UserInfo(ctx context.Context, bearer string) (map[string]any, error) {
	p, err := s.Authenticate(ctx, bearer)
	if err != nil || p.Session.Scopes == nil || !slices.Contains(p.Session.Scopes, ScopeOpenID) {
		return nil, oauthErr(http.StatusUnauthorized, "invalid_token", "The access token is invalid, expired or was not issued to a relying party.")
	}
	claims := userClaims(p.User, p.Session.Scopes)
	claims["sub"] = p.User.ID.String()
	if client, err := s.q.GetApp(ctx, p.Session.AppID); err == nil {
		claims["sub"] = s.subjectFor(client, p.Session, p.User.ID).String()
	}
	return claims, nil
}

// RevokeToken implements RFC 7009 for a relying party's tokens: it ends the
// delegated session. Unknown tokens, and tokens of other clients, succeed
// silently, as the RFC requires.
func (s *Service) RevokeToken(ctx context.Context, meta RequestMeta, clientID, secret, token string) error {
	client, err := s.authenticateClient(ctx, clientID, secret)
	if err != nil {
		return err
	}
	ctx = WithProject(ctx, client.ProjectID)
	var sid uuid.UUID
	if id, hash, ok := secrettoken.ParseRefresh(token); ok {
		if rt, err := s.q.GetRefreshToken(ctx, id); err == nil && secrettoken.Equal(rt.TokenHash, hash) {
			sid = rt.SessionID
		}
	} else if claims, err := s.Tokens.Verify(ctx, token); err == nil {
		sid = claims.SessionID
	}
	if sid == uuid.Nil {
		return nil
	}
	session, err := s.q.GetProjectSession(ctx, dbgen.GetProjectSessionParams{ID: sid, ProjectID: client.ProjectID})
	if err != nil || session.AppID != client.ID {
		return nil //nolint:nilerr // another client's token: nothing to do, and nothing to reveal
	}
	return s.inTx(ctx, func(t *txScope) error {
		return s.revokeSessionTx(ctx, t, meta, sid, ReasonUserLogout, Actor{Type: "system", ID: "oauth:" + client.ID.String()})
	})
}

// ConnectedApp is a relying party the user has granted access to.
type ConnectedApp struct {
	AppID     uuid.UUID
	Name      string
	Scopes    []string
	GrantedAt time.Time
}

// ListConnectedApps lists the relying parties the user has consented to.
func (s *Service) ListConnectedApps(ctx context.Context, p *Principal) ([]ConnectedApp, error) {
	rows, err := s.q.ListOAuthConsents(ctx, p.User.ID)
	if err != nil {
		return nil, fmt.Errorf("service: list consents: %w", err)
	}
	out := make([]ConnectedApp, len(rows))
	for i, r := range rows {
		out[i] = ConnectedApp{AppID: r.AppID, Name: r.AppName, Scopes: r.Scopes, GrantedAt: r.UpdatedAt}
	}
	return out, nil
}

// DisconnectApp withdraws consent and signs the relying party out.
func (s *Service) DisconnectApp(ctx context.Context, meta RequestMeta, p *Principal, appID uuid.UUID) error {
	return s.inTx(ctx, func(t *txScope) error {
		n, err := t.q.DeleteOAuthConsent(ctx, dbgen.DeleteOAuthConsentParams{UserID: p.User.ID, AppID: appID})
		if err != nil {
			return fmt.Errorf("service: delete consent: %w", err)
		}
		if n == 0 {
			return ErrNotFound
		}
		now, reason := s.now(), ReasonUserLogout
		ids, err := t.q.RevokeUserAppSessions(ctx, dbgen.RevokeUserAppSessionsParams{UserID: p.User.ID, AppID: appID, Now: &now, Reason: &reason})
		if err != nil {
			return fmt.Errorf("service: revoke app sessions: %w", err)
		}
		for _, id := range ids {
			t.emit(ctx, EventSessionRevoked, sessionPayload(id, p.User.ID, &appID, reason))
		}
		t.onCommit(func(ctx context.Context) {
			for _, id := range ids {
				s.publishSessionRevoked(ctx, id, now, reason)
			}
			s.audit(ctx, meta, auditEntry{Actor: userActor(p.User.ID), Action: "oauth.consent_revoked", TargetType: "app", TargetID: appID.String()})
		})
		return nil
	})
}

// ProviderSettings is the project's OIDC provider configuration.
type ProviderSettings struct {
	PortalAppID *uuid.UUID
	// Hosted means the portal is Og-Auth's own hosted pages (UI-3).
	Hosted bool
}

// hostedPrefix is the start of the app URL of a hosted-pages portal.
func (s *Service) hostedPrefix(ctx context.Context) string {
	return s.hostedBase(ctx) + "/hosted/?app="
}

// hostedBase is where a project's hosted pages live: its custom domain if
// it has one (so people see the project's own address), else the server.
func (s *Service) hostedBase(ctx context.Context) string {
	if pc := s.projectConf(ctx, mustProject(ctx)); pc != nil && pc.domain != "" && pc.ownIssuer {
		return s.domainIssuerURL(pc)
	}
	return s.Config.Issuer()
}

// isHosted reports whether app is the project's hosted pages, wherever
// they are served.
func (s *Service) isHosted(app dbgen.App) bool {
	return app.AppUrl != nil && strings.HasSuffix(*app.AppUrl, "/hosted/?app="+app.ID.String())
}

func originOf(raw string) string {
	if u, err := url.Parse(raw); err == nil {
		return u.Scheme + "://" + u.Host
	}
	return raw
}

// moveHostedPages points the project's hosted pages at its current base
// (custom domain or server), after a domain change.
func (s *Service) moveHostedPages(ctx context.Context, t *txScope, project uuid.UUID) error {
	apps, err := t.q.ListApps(ctx, project)
	if err != nil {
		return err
	}
	base := s.hostedBase(ctx)
	for _, a := range apps {
		if !s.isHosted(a) {
			continue
		}
		appURL := base + "/hosted/?app=" + a.ID.String()
		origins := []string{originOf(base)}
		if o := originOf(s.Config.Issuer()); o != origins[0] {
			origins = append(origins, o)
		}
		t.onFinish(func(context.Context) { s.forgetApps() })
		if err := t.q.SetAppURLAndOrigins(ctx, dbgen.SetAppURLAndOriginsParams{ID: a.ID, ProjectID: project, AppUrl: &appURL, AllowedOrigins: origins, Now: s.now()}); err != nil {
			return err
		}
	}
	return nil
}

// enableHostedPages makes Og-Auth's hosted pages the project's portal,
// creating the app behind them the first time.
func (s *Service) enableHostedPages(ctx context.Context, meta RequestMeta, actor Actor, project uuid.UUID) (uuid.UUID, error) {
	apps, err := s.q.ListApps(ctx, project)
	if err != nil {
		return uuid.Nil, fmt.Errorf("service: list apps: %w", err)
	}
	for _, a := range apps {
		if s.isHosted(a) {
			return a.ID, nil
		}
	}
	proj, err := s.q.GetProject(ctx, project)
	if err != nil {
		return uuid.Nil, fmt.Errorf("service: load project: %w", err)
	}
	origin := originOf(s.hostedBase(ctx))
	id := newID()
	appURL := s.hostedPrefix(ctx) + id.String()
	app, err := s.q.CreateApp(ctx, dbgen.CreateAppParams{ProjectID: project,
		ID: id, Name: proj.Name, Type: "spa", RedirectUris: []string{}, AllowedOrigins: []string{origin},
		TokenSettings: []byte("{}"), AppUrl: &appURL, AllowedScopes: []string{}, Now: s.now(),
	})
	if err != nil {
		return uuid.Nil, fmt.Errorf("service: create hosted pages app: %w", err)
	}
	s.audit(ctx, meta, auditEntry{Actor: actor, Action: "app.created", TargetType: "app", TargetID: app.ID.String(),
		Details: map[string]any{"hosted_pages": true}})
	return app.ID, nil
}

// AdminGetProviderSettings returns the project's provider settings.
func (s *Service) AdminGetProviderSettings(ctx context.Context) (ProviderSettings, error) {
	proj, err := s.CurrentProject(ctx)
	if err != nil {
		return ProviderSettings{}, err
	}
	out := ProviderSettings{PortalAppID: proj.PortalAppID}
	if proj.PortalAppID != nil {
		if app, err := s.q.GetProjectApp(ctx, dbgen.GetProjectAppParams{ID: *proj.PortalAppID, ProjectID: proj.ID}); err == nil {
			out.Hosted = s.isHosted(app)
		}
	}
	return out, nil
}

// AdminSetProviderSettings picks the portal app. It must be a first-party
// browser app of the project with an app URL.
func (s *Service) AdminSetProviderSettings(ctx context.Context, meta RequestMeta, actor Actor, in ProviderSettings) (ProviderSettings, error) {
	project, err := projectOf(ctx)
	if err != nil {
		return ProviderSettings{}, err
	}
	if in.Hosted {
		id, err := s.enableHostedPages(ctx, meta, actor, project)
		if err != nil {
			return ProviderSettings{}, err
		}
		in.PortalAppID = &id
	} else if in.PortalAppID != nil {
		app, err := s.q.GetProjectApp(ctx, dbgen.GetProjectAppParams{ID: *in.PortalAppID, ProjectID: project})
		if notFound(err) {
			return ProviderSettings{}, validationError(FieldError{Field: "portal_app_id", Message: "No app with this ID in the project."})
		} else if err != nil {
			return ProviderSettings{}, fmt.Errorf("service: load app: %w", err)
		}
		if !cookieMode(app) || app.AppUrl == nil || *app.AppUrl == "" {
			return ProviderSettings{}, validationError(FieldError{Field: "portal_app_id", Message: "The portal must be a browser app (spa or web) with an app URL."})
		}
	}
	proj, err := s.q.SetProjectPortal(ctx, dbgen.SetProjectPortalParams{ID: project, PortalAppID: in.PortalAppID, Now: s.now()})
	if err != nil {
		return ProviderSettings{}, fmt.Errorf("service: set portal: %w", err)
	}
	s.audit(ctx, meta, auditEntry{Actor: actor, Action: "oidc.settings_updated", TargetType: "project", TargetID: project.String()})
	return ProviderSettings{PortalAppID: proj.PortalAppID, Hosted: in.Hosted}, nil
}

// AdminRotateClientSecret issues a relying party a new client secret,
// shown once. The old one stops working at once.
func (s *Service) AdminRotateClientSecret(ctx context.Context, meta RequestMeta, actor Actor, appID uuid.UUID) (string, error) {
	app, err := s.AdminGetApp(ctx, appID)
	if err != nil {
		return "", err
	}
	if app.Type != appTypeOIDC && app.Type != appTypeM2M {
		return "", validationError(FieldError{Field: "type", Message: "Only relying parties (type oidc) and machine apps (type m2m) have client secrets."})
	}
	token, _ := secrettoken.NewOpaque()
	secret := "ogcs_" + token
	defer s.forgetApps()
	if err := s.q.SetAppClientSecret(ctx, dbgen.SetAppClientSecretParams{
		ID: app.ID, ProjectID: app.ProjectID, ClientSecretHash: secrettoken.Hash(secret), Now: s.now(),
	}); err != nil {
		return "", fmt.Errorf("service: set client secret: %w", err)
	}
	s.audit(ctx, meta, auditEntry{Actor: actor, Action: "app.client_secret_rotated", TargetType: "app", TargetID: app.ID.String()})
	return secret, nil
}

// Discovery is the OpenID Provider metadata (OIDC Discovery §3).
func (s *Service) Discovery(ctx context.Context) (map[string]any, error) {
	alg, err := s.Tokens.SigningAlg(ctx, mustProject(ctx))
	if err != nil {
		return nil, err
	}
	iss := s.issuer(ctx)
	return map[string]any{
		"issuer":                                        iss,
		"authorization_endpoint":                        iss + "/oauth2/authorize",
		"token_endpoint":                                iss + "/oauth2/token",
		"userinfo_endpoint":                             iss + "/oauth2/userinfo",
		"revocation_endpoint":                           iss + "/oauth2/revoke",
		"introspection_endpoint":                        iss + "/oauth2/introspect",
		"registration_endpoint":                         iss + "/oauth2/register",
		"pushed_authorization_request_endpoint":         iss + "/oauth2/par",
		"require_pushed_authorization_requests":         false,
		"end_session_endpoint":                          iss + "/oauth2/logout",
		"jwks_uri":                                      iss + "/.well-known/jwks.json",
		"scopes_supported":                              SupportedScopes,
		"response_types_supported":                      []string{"code"},
		"response_modes_supported":                      []string{"query"},
		"grant_types_supported":                         []string{"authorization_code", "refresh_token", "client_credentials"},
		"subject_types_supported":                       []string{"public", "pairwise"},
		"prompt_values_supported":                       []string{"none", "login", "consent"},
		"backchannel_logout_supported":                  true,
		"backchannel_logout_session_supported":          true,
		"introspection_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post"},
		"id_token_signing_alg_values_supported":         []string{alg},
		"token_endpoint_auth_methods_supported":         []string{"client_secret_basic", "client_secret_post", "none"},
		"revocation_endpoint_auth_methods_supported":    []string{"client_secret_basic", "client_secret_post", "none"},
		"code_challenge_methods_supported":              []string{"S256"},
		"claims_supported": []string{"sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "amr", "acr", "sid",
			"email", "email_verified", "name", "picture", "locale", "updated_at"},
		"authorization_response_iss_parameter_supported": true,
		"claims_parameter_supported":                     false,
		"request_parameter_supported":                    false,
	}, nil
}

// subset reports whether every element of a is in b.
func subset(a, b []string) bool {
	for _, x := range a {
		if !slices.Contains(b, x) {
			return false
		}
	}
	return true
}

// checkAuthorizeParams validates an authorization request's parameters,
// returning an OAuth error code and description on failure.
func checkAuthorizeParams(p AuthorizeParams) (scopes, prompt []string, maxAge *int, code, desc string) {
	if p.ResponseType != "code" {
		return nil, nil, nil, "unsupported_response_type", "Only the authorization code flow (response_type=code) is supported."
	}
	scopes, ok := parseScopes(p.Scope)
	if !ok {
		return nil, nil, nil, "invalid_scope", "Supported scopes: " + strings.Join(SupportedScopes, ", ") + "."
	}
	if !slices.Contains(scopes, ScopeOpenID) {
		return nil, nil, nil, "invalid_scope", "The openid scope is required."
	}
	if p.CodeChallengeMethod != "S256" || !challengRE.MatchString(p.CodeChallenge) {
		return nil, nil, nil, "invalid_request", "PKCE is required: send code_challenge with code_challenge_method=S256."
	}
	if len(p.State) > 1024 || len(p.Nonce) > 256 {
		return nil, nil, nil, "invalid_request", "state or nonce is too long."
	}
	prompt = strings.Fields(p.Prompt)
	if slices.Contains(prompt, "none") && len(prompt) > 1 {
		return nil, nil, nil, "invalid_request", "prompt=none can't be combined with other prompt values."
	}
	if p.MaxAge != "" {
		n, err := strconv.Atoi(p.MaxAge)
		if err != nil || n < 0 {
			return nil, nil, nil, "invalid_request", "max_age must be a non-negative number of seconds."
		}
		maxAge = &n
	}
	return scopes, prompt, maxAge, "", ""
}

// Pushed authorization requests (RFC 9126): the client posts the request
// to the server, authenticated, and sends the browser only a reference.
// Parameters can't be read or altered in the browser, and the request is
// checked before the user sees anything.

const (
	parPrefix = "urn:ietf:params:oauth:request_uri:"
	parTTL    = 90 * time.Second
)

var errBadPushedRequest = newError(http.StatusBadRequest, "invalid_request_uri",
	"This sign-in link has expired or was already used. Go back to the app and start again.")

func parKey(id string) string {
	return "oidc:par:" + base64.RawURLEncoding.EncodeToString(secrettoken.Hash(id))
}

// PushAuthorizationRequest validates and stores an authorization request
// and returns its request_uri and lifetime in seconds.
func (s *Service) PushAuthorizationRequest(ctx context.Context, meta RequestMeta, clientID, secret string, p AuthorizeParams) (string, int, error) {
	if err := s.allowIP(ctx, "oauth2:par", meta, 60); err != nil {
		return "", 0, err
	}
	if s.Redis == nil {
		return "", 0, errOIDCUnavailable
	}
	client, err := s.authenticateClient(ctx, clientID, secret)
	if err != nil {
		return "", 0, err
	}
	if p.ClientID != "" && p.ClientID != client.ID.String() {
		return "", 0, oauthErr(http.StatusBadRequest, "invalid_request", "client_id doesn't match the authenticated client.")
	}
	p.ClientID = client.ID.String()
	if !slices.Contains(client.RedirectUris, p.RedirectURI) {
		return "", 0, oauthErr(http.StatusBadRequest, "invalid_request", "redirect_uri is not registered for this client.")
	}
	if _, _, _, code, desc := checkAuthorizeParams(p); code != "" {
		return "", 0, oauthErr(http.StatusBadRequest, code, desc)
	}
	id, _ := secrettoken.NewOpaque()
	raw, _ := json.Marshal(p)
	if err := s.Redis.Set(ctx, parKey(id), raw, parTTL).Err(); err != nil {
		return "", 0, errOIDCUnavailable
	}
	return parPrefix + id, int(parTTL.Seconds()), nil
}

// takePushedRequest uses a request_uri once.
func (s *Service) takePushedRequest(ctx context.Context, uri string) (*AuthorizeParams, error) {
	id, ok := strings.CutPrefix(uri, parPrefix)
	if !ok || id == "" || len(id) > 512 {
		return nil, errBadPushedRequest
	}
	raw, err := s.Redis.GetDel(ctx, parKey(id)).Bytes()
	if err != nil {
		return nil, errBadPushedRequest
	}
	var p AuthorizeParams
	if json.Unmarshal(raw, &p) != nil {
		return nil, errBadPushedRequest
	}
	return &p, nil
}
