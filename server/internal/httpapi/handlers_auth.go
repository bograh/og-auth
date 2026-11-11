package httpapi

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/og-auth/og-auth/server/internal/api"
	"github.com/og-auth/og-auth/server/internal/secrettoken"
	"github.com/og-auth/og-auth/server/internal/service"
)

var accepted = api.Accepted{Status: "accepted"}

// writeTokens answers with new tokens. Browser apps get the refresh token
// only as an HttpOnly cookie (SES-5); other apps get it in the body (SES-6).
func (s *Server) writeTokens(w http.ResponseWriter, t *service.Tokens) {
	body := api.AuthTokens{
		Status: api.AuthTokensStatusAuthenticated, AccessToken: t.AccessToken, TokenType: "Bearer",
		ExpiresIn: t.ExpiresIn, SessionId: t.SessionID,
	}
	if t.CookieMode {
		s.setRefreshCookie(w, t.RefreshToken, t.RefreshExpiresAt)
	} else {
		body.RefreshToken = &t.RefreshToken
	}
	writeJSON(w, http.StatusOK, body)
}

// SignUp handles POST /v1/signup.
func (s *Server) SignUp(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AppID       uuid.UUID `json:"app_id"`
		Email       string    `json:"email"`
		Password    string    `json:"password"`
		DisplayName string    `json:"display_name"`
		Locale      string    `json:"locale"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	if err := s.deps.Service.SignUp(r.Context(), s.meta(r), service.SignUpInput{
		AppID: req.AppID, Email: req.Email, Password: req.Password, DisplayName: req.DisplayName, Locale: req.Locale,
	}); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusAccepted, accepted)
}

// SignInWithPassword handles POST /v1/signin/password.
func (s *Server) SignInWithPassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AppID    uuid.UUID `json:"app_id"`
		Email    string    `json:"email"`
		Password string    `json:"password"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	res, err := s.deps.Service.SignInPassword(r.Context(), s.meta(r), req.AppID, req.Email, req.Password)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.writeSignIn(w, res)
}

// VerifyMfaChallenge handles POST /v1/mfa/challenge/verify.
func (s *Server) VerifyMfaChallenge(w http.ResponseWriter, r *http.Request) {
	var req struct {
		MFAToken    string          `json:"mfa_token"`
		Method      string          `json:"method"`
		Code        string          `json:"code"`
		ChallengeID string          `json:"challenge_id"`
		Credential  json.RawMessage `json:"credential"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	code := req.Code
	if req.Method == service.MethodWebAuthn {
		code = req.ChallengeID + "\n" + string(req.Credential)
	}
	tokens, err := s.deps.Service.VerifyMFA(r.Context(), s.meta(r), req.MFAToken, req.Method, code)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.writeTokens(w, tokens)
}

// GetCsrfToken handles GET /v1/csrf. The token is not a secret from the
// page that requests it; what matters is that another site can neither
// read it (CORS) nor set the cookie.
func (s *Server) GetCsrfToken(w http.ResponseWriter, r *http.Request) {
	token := s.cookie(r, "og_csrf")
	if len(token) < 32 || len(token) > 128 {
		token, _ = secrettoken.NewOpaque()
	}
	http.SetCookie(w, s.newCookie("og_csrf", token, time.Now().Add(365*24*time.Hour)))
	writeJSON(w, http.StatusOK, api.CsrfTokenResponse{CsrfToken: token})
}

// GetPublicApp handles GET /v1/apps/{app_id}.
func (s *Server) GetPublicApp(w http.ResponseWriter, r *http.Request, appID api.AppId) {
	app, err := s.deps.Service.GetPublicApp(r.Context(), appID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	providers := make([]api.ProviderType, len(app.Providers))
	for i, p := range app.Providers {
		providers[i] = api.ProviderType(p)
	}
	w.Header().Set("Cache-Control", "public, max-age=60")
	oidcProviders := make([]struct {
		Name string `json:"name"`
		Slug string `json:"slug"`
	}, len(app.OIDCProviders))
	for i, p := range app.OIDCProviders {
		oidcProviders[i].Slug, oidcProviders[i].Name = p[0], p[1]
	}
	out := struct {
		api.PublicApp
		Appearance service.Appearance `json:"appearance"`
	}{PublicApp: api.PublicApp{Id: app.ID, Name: app.Name, Providers: providers, OidcProviders: &oidcProviders}, Appearance: app.Appearance}
	writeJSON(w, http.StatusOK, out)
}

// RefreshToken handles POST /v1/token/refresh.
func (s *Server) RefreshToken(w http.ResponseWriter, r *http.Request, _ api.RefreshTokenParams) {
	var req struct {
		RefreshToken string `json:"refresh_token"`
	}
	if !s.decodeOptional(w, r, &req) {
		return
	}
	token, fromCookie := req.RefreshToken, false
	if token == "" {
		if token = s.cookie(r, "og_rt"); token != "" {
			fromCookie = true
			// The browser attaches the cookie by itself, so prove the
			// request comes from an allowed page (SEC-8).
			if !s.csrfOK(r) {
				s.fail(w, r, errCSRF)
				return
			}
		}
	}
	if token == "" {
		s.fail(w, r, service.ErrInvalidRefresh)
		return
	}
	tokens, err := s.deps.Service.Refresh(r.Context(), s.meta(r), token)
	if err != nil {
		if fromCookie && err == service.ErrInvalidRefresh { //nolint:errorlint // sentinel
			s.clearRefreshCookie(w)
		}
		s.fail(w, r, err)
		return
	}
	s.writeTokens(w, tokens)
}

// SignOut handles POST /v1/signout.
func (s *Server) SignOut(w http.ResponseWriter, r *http.Request, _ api.SignOutParams) {
	access, refresh := bearer(r), s.cookie(r, "og_rt")
	if refresh != "" && !s.csrfOK(r) {
		if access == "" {
			s.fail(w, r, errCSRF)
			return
		}
		refresh = "" // rely on the access token alone
	}
	if err := s.deps.Service.SignOut(r.Context(), s.meta(r), access, refresh); err != nil {
		s.fail(w, r, err)
		return
	}
	s.clearRefreshCookie(w)
	w.WriteHeader(http.StatusNoContent)
}

// ForgotPassword handles POST /v1/password/forgot.
func (s *Server) ForgotPassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AppID uuid.UUID `json:"app_id"`
		Email string    `json:"email"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	if err := s.deps.Service.ForgotPassword(r.Context(), s.meta(r), req.AppID, req.Email); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusAccepted, accepted)
}

// ResetPassword handles POST /v1/password/reset.
func (s *Server) ResetPassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token       string `json:"token"`
		NewPassword string `json:"new_password"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	if err := s.deps.Service.ResetPassword(r.Context(), s.meta(r), req.Token, req.NewPassword); err != nil {
		s.fail(w, r, err)
		return
	}
	s.clearRefreshCookie(w)
	w.WriteHeader(http.StatusNoContent)
}

// VerifyEmail handles POST /v1/email/verify.
func (s *Server) VerifyEmail(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token string `json:"token"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	if err := s.deps.Service.VerifyEmail(r.Context(), s.meta(r), req.Token); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ResendEmailVerification handles POST /v1/email/verify/resend.
func (s *Server) ResendEmailVerification(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AppID uuid.UUID `json:"app_id"`
		Email string    `json:"email"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	if err := s.deps.Service.ResendVerification(r.Context(), s.meta(r), req.AppID, req.Email); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusAccepted, accepted)
}

// BeginOAuth handles GET /v1/oauth/{provider}/authorize.
func (s *Server) BeginOAuth(w http.ResponseWriter, r *http.Request, provider api.Provider, params api.BeginOAuthParams) {
	state := ""
	if params.State != nil {
		state = *params.State
	}
	challenge := ""
	if params.CodeChallenge != nil {
		if params.CodeChallengeMethod == nil || *params.CodeChallengeMethod != "S256" {
			writeProblem(w, r, http.StatusBadRequest, "invalid_request", "Only code_challenge_method=S256 is supported.")
			return
		}
		challenge = *params.CodeChallenge
	}
	target, err := s.deps.Service.BeginOAuth(r.Context(), s.meta(r), provider, params.AppId, params.RedirectUri, state, challenge)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	http.Redirect(w, r, target, http.StatusFound) //nolint:gosec // the provider URL built by the service from stored configuration
}

// CompleteOAuth handles GET /v1/oauth/{provider}/callback.
func (s *Server) CompleteOAuth(w http.ResponseWriter, r *http.Request, provider api.Provider, params api.CompleteOAuthParams) {
	code, providerErr := "", ""
	if params.Code != nil {
		code = *params.Code
	}
	if params.Error != nil {
		providerErr = *params.Error
	}
	s.completeOAuth(w, r, provider, code, params.State, providerErr, "", http.StatusFound)
}

// CompleteOAuthFormPost handles POST /v1/oauth/{provider}/callback, for
// providers using response_mode=form_post (Apple).
func (s *Server) CompleteOAuthFormPost(w http.ResponseWriter, r *http.Request, provider api.Provider) {
	if err := r.ParseForm(); err != nil {
		writeProblem(w, r, http.StatusBadRequest, "invalid_request", "The request body is not valid form data.")
		return
	}
	f := r.PostForm
	// 303: the provider posted; the browser continues with a GET.
	s.completeOAuth(w, r, provider, f.Get("code"), f.Get("state"), f.Get("error"), f.Get("user"), http.StatusSeeOther)
}

func (s *Server) completeOAuth(w http.ResponseWriter, r *http.Request, provider, code, state, providerErr, user string, status int) {
	res, err := s.deps.Service.CompleteOAuth(r.Context(), s.meta(r), provider, code, state, providerErr, user)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if res.Tokens != nil {
		// Social login is offered to browser apps only, so the session is
		// always delivered as the refresh cookie; the page then calls
		// /v1/token/refresh for an access token.
		s.setRefreshCookie(w, res.Tokens.RefreshToken, res.Tokens.RefreshExpiresAt)
	}
	// The registered redirect URI was validated when the flow began.
	http.Redirect(w, r, res.RedirectURL, status) //nolint:gosec // target comes from the app's exact-match allowlist
}

// ExchangeOAuthCode handles POST /v1/oauth/token: a native app redeems its
// social sign-in code with its PKCE verifier.
func (s *Server) ExchangeOAuthCode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AppID        uuid.UUID `json:"app_id"`
		Code         string    `json:"code"`
		CodeVerifier string    `json:"code_verifier"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	res, err := s.deps.Service.ExchangeNativeCode(r.Context(), s.meta(r), req.AppID, req.Code, req.CodeVerifier)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.writeSignIn(w, res)
}
