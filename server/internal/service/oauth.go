package service

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/google/uuid"
	"golang.org/x/oauth2"

	"github.com/og-auth/og-auth/server/internal/db/dbgen"
	ogmail "github.com/og-auth/og-auth/server/internal/mail"
	"github.com/og-auth/og-auth/server/internal/secrettoken"
)

const (
	oauthStateTTL = 10 * time.Minute
	amrFederated  = "fed"
)

// OAuthEndpoints locates a social provider. The zero value means the
// provider's real endpoints; tests point these at a fake.
type OAuthEndpoints struct {
	// Issuer is the OIDC issuer (Google). Endpoints come from discovery.
	Issuer string
	// AuthURL, TokenURL and APIURL are used for plain OAuth 2.0 (GitHub).
	AuthURL, TokenURL, APIURL string
}

var defaultOAuthEndpoints = map[string]OAuthEndpoints{
	providerTypeGoogle: {Issuer: "https://accounts.google.com"},
	providerTypeGitHub: { //nolint:gosec // public endpoint URLs, not credentials
		AuthURL: "https://github.com/login/oauth/authorize", TokenURL: "https://github.com/login/oauth/access_token",
		APIURL: "https://api.github.com",
	},
}

var defaultOAuthScopes = map[string][]string{
	providerTypeGoogle: {oidc.ScopeOpenID, "email", "profile"},
	providerTypeGitHub: {"read:user", "user:email"},
}

// oauthHTTP bounds calls to providers.
var oauthHTTP = &http.Client{Timeout: 10 * time.Second}

type oauthState struct {
	Provider    string    `json:"p"`
	AppID       uuid.UUID `json:"a"`
	RedirectURI string    `json:"r"`
	ClientState string    `json:"s"`
	Verifier    string    `json:"v"`
	Nonce       string    `json:"n"`
	// LinkUserID is set when a signed-in user is adding this provider to
	// their account rather than signing in.
	LinkUserID *uuid.UUID `json:"l,omitempty"`
}

func oauthStateKey(state string) string {
	return "oauth:state:" + hex.EncodeToString(secrettoken.Hash(state))
}

var (
	errOAuthUnavailable = newError(http.StatusServiceUnavailable, "social_login_unavailable", "Social sign-in is temporarily unavailable. Try again shortly.")
	errProviderNotFound = newError(http.StatusNotFound, "provider_not_enabled", "This sign-in provider is not enabled.")
	errBadRedirect      = newError(http.StatusBadRequest, "invalid_redirect_uri", "The redirect_uri is not registered for this app.")
	errBadState         = newError(http.StatusBadRequest, "invalid_state", "This sign-in attempt has expired. Start again.")
)

type oidcCache struct {
	mu        sync.Mutex
	providers map[string]*oidc.Provider
}

func (s *Service) endpoints(providerType string) OAuthEndpoints {
	if ep, ok := s.OAuth[providerType]; ok {
		return ep
	}
	return defaultOAuthEndpoints[providerType]
}

// oidcProvider returns the discovered OIDC provider, cached after first use.
func (s *Service) oidcProvider(ctx context.Context, issuer string) (*oidc.Provider, error) {
	s.oidc.mu.Lock()
	defer s.oidc.mu.Unlock()
	if p, ok := s.oidc.providers[issuer]; ok {
		return p, nil
	}
	p, err := oidc.NewProvider(oidc.ClientContext(ctx, oauthHTTP), issuer)
	if err != nil {
		return nil, fmt.Errorf("service: OIDC discovery for %s: %w", issuer, err)
	}
	if s.oidc.providers == nil {
		s.oidc.providers = map[string]*oidc.Provider{}
	}
	s.oidc.providers[issuer] = p
	return p, nil
}

// oauthConfig builds the OAuth client for an enabled provider.
func (s *Service) oauthConfig(ctx context.Context, providerType string) (*oauth2.Config, error) {
	if _, known := defaultOAuthEndpoints[providerType]; !known {
		return nil, errProviderNotFound
	}
	row, err := s.q.GetOAuthProviderByType(ctx, dbgen.GetOAuthProviderByTypeParams{Type: providerType, ProjectID: mustProject(ctx)})
	if notFound(err) || (err == nil && !row.Enabled) {
		return nil, errProviderNotFound
	} else if err != nil {
		return nil, fmt.Errorf("service: load provider: %w", err)
	}
	secret, err := s.Sealer.Open(ctx, row.ClientSecretEncrypted, providerAAD(row.ID))
	if err != nil {
		return nil, fmt.Errorf("service: decrypt client secret: %w", err)
	}
	ep := s.endpoints(providerType)
	cfg := &oauth2.Config{
		ClientID: row.ClientID, ClientSecret: string(secret),
		RedirectURL: s.Config.Issuer() + "/v1/oauth/" + providerType + "/callback",
		Endpoint:    oauth2.Endpoint{AuthURL: ep.AuthURL, TokenURL: ep.TokenURL, AuthStyle: oauth2.AuthStyleInParams},
	}
	if ep.Issuer != "" {
		p, err := s.oidcProvider(ctx, ep.Issuer)
		if err != nil {
			s.Logger.ErrorContext(ctx, "OIDC discovery failed", slog.Any("err", err))
			return nil, errOAuthUnavailable
		}
		cfg.Endpoint = p.Endpoint()
		cfg.Endpoint.AuthStyle = oauth2.AuthStyleInParams
	}
	cfg.Scopes = slices.Clone(defaultOAuthScopes[providerType])
	for _, sc := range row.Scopes {
		if !slices.Contains(cfg.Scopes, sc) {
			cfg.Scopes = append(cfg.Scopes, sc)
		}
	}
	return cfg, nil
}

// BeginOAuth starts a social login and returns the provider URL to send
// the browser to (AUTH-6). It uses PKCE (S256), state and nonce (SEC-10).
func (s *Service) BeginOAuth(ctx context.Context, meta RequestMeta, providerType string, appID uuid.UUID, redirectURI, clientState string) (string, error) {
	return s.beginOAuth(ctx, meta, providerType, appID, redirectURI, clientState, nil)
}

// BeginLinkIdentity starts adding a social provider to the signed-in
// user's account (AUTH-8). The browser is sent to the returned URL.
func (s *Service) BeginLinkIdentity(ctx context.Context, meta RequestMeta, p *Principal, providerType, redirectURI string) (string, error) {
	if err := s.requireRecentAuth(p); err != nil {
		return "", err
	}
	return s.beginOAuth(ctx, meta, providerType, p.Session.AppID, redirectURI, "", &p.User.ID)
}

func (s *Service) beginOAuth(ctx context.Context, meta RequestMeta, providerType string, appID uuid.UUID, redirectURI, clientState string, linkUser *uuid.UUID) (string, error) {
	if err := s.allowIP(ctx, "oauth", meta, 30); err != nil {
		return "", err
	}
	if s.Redis == nil {
		return "", errOAuthUnavailable
	}
	ctx, app, err := s.enterApp(ctx, appID)
	if err != nil {
		return "", err
	}
	if !cookieMode(app) {
		return "", newError(http.StatusBadRequest, "unsupported_app_type", "Social sign-in is available for browser apps (spa, web) only.")
	}
	// SEC-9: exact match against the registered list; no prefixes, no wildcards.
	if !slices.Contains(app.RedirectUris, redirectURI) {
		return "", errBadRedirect
	}
	if len(clientState) > 512 {
		return "", newError(http.StatusBadRequest, "invalid_request", "state is too long.")
	}
	cfg, err := s.oauthConfig(ctx, providerType)
	if err != nil {
		return "", err
	}

	state, _ := secrettoken.NewOpaque()
	nonce, _ := secrettoken.NewOpaque()
	verifier := oauth2.GenerateVerifier()
	raw, _ := json.Marshal(oauthState{
		Provider: providerType, AppID: app.ID, RedirectURI: redirectURI, ClientState: clientState, Verifier: verifier, Nonce: nonce,
		LinkUserID: linkUser,
	})
	if err := s.Redis.Set(ctx, oauthStateKey(state), raw, oauthStateTTL).Err(); err != nil {
		s.Logger.ErrorContext(ctx, "oauth state could not be stored", slog.Any("err", err))
		return "", errOAuthUnavailable
	}
	return cfg.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier), oauth2.SetAuthURLParam("nonce", nonce)), nil
}

// OAuthResult tells the HTTP layer where to send the browser after a
// social login, and which refresh cookie to set, if any.
type OAuthResult struct {
	RedirectURL string
	Tokens      *Tokens
}

type socialProfile struct {
	Subject, Email, Name, AvatarURL string
}

// redirectWith appends parameters to the app's registered redirect URI.
func redirectWith(st oauthState, params map[string]string) string {
	u, err := url.Parse(st.RedirectURI)
	if err != nil {
		return st.RedirectURI
	}
	q := u.Query()
	for k, v := range params {
		q.Set(k, v)
	}
	if st.ClientState != "" {
		q.Set("state", st.ClientState)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// CompleteOAuth handles the provider's redirect back. Once the state is
// known to be ours, every outcome, including failures, is a redirect to the
// app's registered URI with og_action or og_error set.
func (s *Service) CompleteOAuth(ctx context.Context, meta RequestMeta, providerType, code, state, providerError string) (*OAuthResult, error) {
	if s.Redis == nil {
		return nil, errOAuthUnavailable
	}
	if state == "" || len(state) > 512 {
		return nil, errBadState
	}
	// Single use: a replayed callback finds nothing.
	raw, err := s.Redis.GetDel(ctx, oauthStateKey(state)).Bytes()
	if err != nil {
		return nil, errBadState
	}
	var st oauthState
	if json.Unmarshal(raw, &st) != nil || st.Provider != providerType {
		return nil, errBadState
	}
	// The app named in the state decides the project, and with it which
	// provider credentials exchange the code.
	ctx, app, appErr := s.enterApp(ctx, st.AppID)
	fail := func(code string) (*OAuthResult, error) {
		s.audit(ctx, meta, auditEntry{Actor: anonymous, Action: "signin.social", Result: resultFailure,
			Details: map[string]any{"provider": providerType, "reason": code}})
		return &OAuthResult{RedirectURL: redirectWith(st, map[string]string{"og_error": code})}, nil
	}
	if appErr != nil {
		return fail("unknown_app")
	}
	if providerError != "" || code == "" {
		return fail("access_denied")
	}

	cfg, err := s.oauthConfig(ctx, providerType)
	if err != nil {
		return fail("provider_unavailable")
	}
	httpCtx := context.WithValue(ctx, oauth2.HTTPClient, oauthHTTP)
	token, err := cfg.Exchange(httpCtx, code, oauth2.VerifierOption(st.Verifier))
	if err != nil {
		s.Logger.WarnContext(ctx, "oauth code exchange failed", slog.String("provider", providerType), slog.Any("err", scrubOAuthErr(err)))
		return fail("exchange_failed")
	}

	var profile *socialProfile
	switch providerType {
	case providerTypeGoogle:
		profile, err = s.googleProfile(ctx, cfg, token, st.Nonce)
	case providerTypeGitHub:
		profile, err = s.githubProfile(httpCtx, cfg, token)
	}
	if errors.Is(err, errUnverifiedEmail) {
		return fail("email_not_verified")
	} else if err != nil {
		s.Logger.WarnContext(ctx, "oauth profile could not be verified", slog.String("provider", providerType), slog.Any("err", err))
		return fail("profile_failed")
	}

	if st.LinkUserID != nil {
		failure, err := s.linkIdentity(ctx, meta, *st.LinkUserID, providerType, profile, app)
		if err != nil {
			return nil, err
		}
		if failure != "" {
			return fail(failure)
		}
		return &OAuthResult{RedirectURL: redirectWith(st, map[string]string{"og_action": "identity_linked"})}, nil
	}
	user, failure, err := s.resolveSocialUser(ctx, meta, app, providerType, profile)
	if err != nil {
		return nil, err
	}
	if failure != "" {
		return fail(failure)
	}

	res, err := s.completeFirstFactor(ctx, meta, user, app, []string{amrFederated})
	if errors.Is(err, ErrSSORequired) {
		return fail("sso_required")
	} else if err != nil {
		return nil, err
	}
	if res.MFAEnrollment != nil {
		return &OAuthResult{RedirectURL: redirectWith(st, map[string]string{"og_action": "mfa_enroll", "og_token": res.MFAEnrollment.Token})}, nil
	}
	if res.MFA != nil {
		return &OAuthResult{RedirectURL: redirectWith(st, map[string]string{"og_action": "mfa", "og_token": res.MFA.Token})}, nil
	}
	return &OAuthResult{RedirectURL: redirectWith(st, map[string]string{"og_action": "signed_in"}), Tokens: res.Tokens}, nil
}

// scrubOAuthErr keeps provider error codes but drops response bodies,
// which could echo the authorization code.
func scrubOAuthErr(err error) error {
	var re *oauth2.RetrieveError
	if errors.As(err, &re) {
		return fmt.Errorf("token endpoint returned %q", re.ErrorCode)
	}
	return errors.New("token request failed")
}

var errUnverifiedEmail = errors.New("provider email is not verified")

// googleProfile fully validates the ID token (SEC-10): signature, issuer,
// audience, expiry and nonce.
func (s *Service) googleProfile(ctx context.Context, cfg *oauth2.Config, token *oauth2.Token, nonce string) (*socialProfile, error) {
	rawID, _ := token.Extra("id_token").(string)
	if rawID == "" {
		return nil, errors.New("no id_token in token response")
	}
	provider, err := s.oidcProvider(ctx, s.endpoints(providerTypeGoogle).Issuer)
	if err != nil {
		return nil, err
	}
	idToken, err := provider.Verifier(&oidc.Config{ClientID: cfg.ClientID}).Verify(oidc.ClientContext(ctx, oauthHTTP), rawID)
	if err != nil {
		return nil, fmt.Errorf("id_token rejected: %w", err)
	}
	if !secrettoken.Equal([]byte(idToken.Nonce), []byte(nonce)) {
		return nil, errors.New("id_token nonce mismatch")
	}
	var claims struct {
		Email         string `json:"email"`
		EmailVerified any    `json:"email_verified"`
		Name          string `json:"name"`
		Picture       string `json:"picture"`
	}
	if err := idToken.Claims(&claims); err != nil {
		return nil, fmt.Errorf("id_token claims: %w", err)
	}
	// Some providers send the boolean as a string.
	if verified := claims.EmailVerified == true || claims.EmailVerified == "true"; !verified || claims.Email == "" {
		return nil, errUnverifiedEmail
	}
	return &socialProfile{Subject: idToken.Subject, Email: claims.Email, Name: claims.Name, AvatarURL: claims.Picture}, nil
}

func (s *Service) githubGet(ctx context.Context, token *oauth2.Token, path string, into any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.endpoints(providerTypeGitHub).APIURL+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token.AccessToken)
	req.Header.Set("Accept", "application/vnd.github+json")
	res, err := oauthHTTP.Do(req)
	if err != nil {
		return errors.New("github api request failed")
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("github api %s returned %d", path, res.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(into)
}

// githubProfile reads the user and their primary, verified email.
func (s *Service) githubProfile(ctx context.Context, _ *oauth2.Config, token *oauth2.Token) (*socialProfile, error) {
	var user struct {
		ID        int64  `json:"id"`
		Login     string `json:"login"`
		Name      string `json:"name"`
		AvatarURL string `json:"avatar_url"`
	}
	if err := s.githubGet(ctx, token, "/user", &user); err != nil {
		return nil, err
	}
	if user.ID == 0 {
		return nil, errors.New("github user has no id")
	}
	var emails []struct {
		Email    string `json:"email"`
		Primary  bool   `json:"primary"`
		Verified bool   `json:"verified"`
	}
	if err := s.githubGet(ctx, token, "/user/emails", &emails); err != nil {
		return nil, err
	}
	name := user.Name
	if name == "" {
		name = user.Login
	}
	for _, e := range emails {
		if e.Primary && e.Verified {
			return &socialProfile{Subject: strconv.FormatInt(user.ID, 10), Email: e.Email, Name: name, AvatarURL: user.AvatarURL}, nil
		}
	}
	return nil, errUnverifiedEmail
}

// resolveSocialUser finds or creates the user for a verified social
// profile. It returns a failure code instead of a user when sign-in must be
// refused.
func (s *Service) resolveSocialUser(ctx context.Context, meta RequestMeta, app dbgen.App, providerType string, profile *socialProfile) (dbgen.User, string, error) {
	email, ok := normalizeEmail(profile.Email)
	if !ok {
		return dbgen.User{}, "email_not_verified", nil
	}
	var user dbgen.User
	var failure string
	err := s.inTx(ctx, func(t *txScope) error {
		identity, err := t.q.GetIdentityByProviderSubject(ctx, dbgen.GetIdentityByProviderSubjectParams{ProjectID: mustProject(ctx), Provider: providerType, ProviderSubject: profile.Subject})
		if err == nil {
			user, err = t.q.GetUser(ctx, dbgen.GetUserParams{ID: identity.UserID, ProjectID: mustProject(ctx)})
			if err != nil {
				return fmt.Errorf("service: load user: %w", err)
			}
			if user.Status != statusActive {
				failure = "account_disabled"
			}
			return nil
		} else if !notFound(err) {
			return fmt.Errorf("service: load identity: %w", err)
		}

		// A new social identity whose email matches an existing account
		// (AUTH-8). Both the provider and Og-Auth must have verified the
		// address: if Og-Auth has not, whoever registered it may not own it,
		// and linking would hand them the real owner's sign-ins.
		if existing, err := t.q.GetLiveUserByEmail(ctx, dbgen.GetLiveUserByEmailParams{Email: email, ProjectID: mustProject(ctx)}); err == nil {
			if !s.Config.Security.AutoLinkVerifiedEmail || existing.EmailVerifiedAt == nil {
				failure = "account_exists"
				return nil
			}
			if existing.Status != statusActive {
				failure = "account_disabled"
				return nil
			}
			if err := s.createLinkedIdentity(ctx, t, meta, existing, providerType, profile, email); err != nil {
				return err
			}
			user = existing
			return nil
		} else if !notFound(err) {
			return fmt.Errorf("service: look up user: %w", err)
		}

		now := s.now()
		md, err := s.preSignUp(ctx, app, providerType, email, meta)
		if err != nil {
			var se *Error
			if errors.As(err, &se) && se.Code == "sign_up_denied" {
				failure = "sign_up_denied"
				return nil
			}
			return err
		}
		user, err = t.q.CreateUser(ctx, dbgen.CreateUserParams{ProjectID: mustProject(ctx),
			ID: newID(), Email: email, EmailVerifiedAt: &now, Status: statusActive,
			DisplayName: strPtr(truncate(profile.Name, 200)), AvatarUrl: strPtr(truncate(profile.AvatarURL, 2048)),
			PublicMetadata: md, PrivateMetadata: []byte("{}"), ServerMetadata: []byte("{}"), Now: now,
		})
		if err != nil {
			return fmt.Errorf("service: create user: %w", err)
		}
		rawProfile, _ := json.Marshal(map[string]string{"name": profile.Name, "avatar_url": profile.AvatarURL})
		if _, err := t.q.CreateIdentity(ctx, dbgen.CreateIdentityParams{ProjectID: mustProject(ctx),
			ID: newID(), UserID: user.ID, Provider: providerType, ProviderSubject: profile.Subject,
			ProviderEmail: &email, RawProfile: rawProfile, Now: now,
		}); err != nil {
			return fmt.Errorf("service: create identity: %w", err)
		}
		t.emit(ctx, EventUserCreated, userPayload(user))
		t.onCommit(func(ctx context.Context) {
			s.audit(ctx, meta, auditEntry{Actor: userActor(user.ID), Action: "user.created", TargetType: "user",
				TargetID: user.ID.String(), Details: map[string]any{"method": providerType}})
		})
		return nil
	})
	if isUniqueViolation(err) {
		return dbgen.User{}, "account_exists", nil
	}
	return user, failure, err
}

// createLinkedIdentity attaches a provider identity to an existing user
// and tells them by email, so a link they did not make is noticed.
func (s *Service) createLinkedIdentity(ctx context.Context, t *txScope, meta RequestMeta, user dbgen.User, providerType string, profile *socialProfile, email string) error {
	rawProfile, _ := json.Marshal(map[string]string{"name": profile.Name, "avatar_url": profile.AvatarURL})
	if _, err := t.q.CreateIdentity(ctx, dbgen.CreateIdentityParams{ProjectID: mustProject(ctx),
		ID: newID(), UserID: user.ID, Provider: providerType, ProviderSubject: profile.Subject,
		ProviderEmail: &email, RawProfile: rawProfile, Now: s.now(),
	}); err != nil {
		return err
	}
	t.emit(ctx, EventIdentityLinked, map[string]any{"user_id": user.ID, "provider": providerType})
	t.onCommit(func(ctx context.Context) {
		s.audit(ctx, meta, auditEntry{Actor: userActor(user.ID), Action: "identity.linked", TargetType: "user",
			TargetID: user.ID.String(), Details: map[string]any{"provider": providerType}})
	})
	name := providerType
	if n, ok := map[string]string{providerTypeGoogle: "Google", providerTypeGitHub: "GitHub"}[providerType]; ok {
		name = n
	}
	return s.Email.EnqueueEmail(ctx, t.tx, user.Email, ogmail.KindIdentityLinked,
		ogmail.Data{AppName: s.appNameFor(ctx, t.q, user.ID), Detail: "Your " + name + " account"})
}

// linkIdentity finishes linking for a signed-in user. The provider email
// need not match theirs: they proved control of both accounts.
func (s *Service) linkIdentity(ctx context.Context, meta RequestMeta, userID uuid.UUID, providerType string, profile *socialProfile, _ dbgen.App) (string, error) {
	var failure string
	err := s.inTx(ctx, func(t *txScope) error {
		if existing, err := t.q.GetIdentityByProviderSubject(ctx, dbgen.GetIdentityByProviderSubjectParams{ProjectID: mustProject(ctx), Provider: providerType, ProviderSubject: profile.Subject}); err == nil {
			if existing.UserID != userID {
				failure = "identity_in_use"
			}
			return nil // already linked to this user: nothing to do
		} else if !notFound(err) {
			return fmt.Errorf("service: load identity: %w", err)
		}
		user, err := t.q.GetUser(ctx, dbgen.GetUserParams{ID: userID, ProjectID: mustProject(ctx)})
		if err != nil || user.Status != statusActive {
			failure = "account_disabled"
			return nil //nolint:nilerr // reported to the user as a failure code
		}
		email, _ := normalizeEmail(profile.Email)
		return s.createLinkedIdentity(ctx, t, meta, user, providerType, profile, email)
	})
	if isUniqueViolation(err) {
		return "identity_in_use", nil
	}
	return failure, err
}
