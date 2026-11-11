package httpapi

import (
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/og-auth/og-auth/server/internal/api"
	"github.com/og-auth/og-auth/server/internal/service"
)

// OpenID Connect provider endpoints (AUTH-13). The protocol endpoints under
// /oauth2 speak RFC 6749 errors ({"error": ...}) rather than problem details,
// because that is what relying-party libraries expect.

func (s *Server) writeDiscovery(w http.ResponseWriter, r *http.Request) {
	doc, err := s.deps.Service.Discovery(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeJSON(w, http.StatusOK, doc)
}

// GetOpenIDConfiguration handles GET /.well-known/openid-configuration.
func (s *Server) GetOpenIDConfiguration(w http.ResponseWriter, r *http.Request) {
	s.writeDiscovery(w, r)
}

// GetOpenIDConfigurationV1 handles GET /v1/.well-known/openid-configuration.
func (s *Server) GetOpenIDConfigurationV1(w http.ResponseWriter, r *http.Request) {
	s.writeDiscovery(w, r)
}

func opt(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// Oauth2Authorize handles GET /oauth2/authorize.
func (s *Server) Oauth2Authorize(w http.ResponseWriter, r *http.Request, p api.Oauth2AuthorizeParams) {
	to, err := s.deps.Service.Authorize(r.Context(), s.meta(r), service.AuthorizeParams{
		ResponseType: opt(p.ResponseType), ClientID: p.ClientId, RedirectURI: p.RedirectUri, Scope: opt(p.Scope),
		State: opt(p.State), Nonce: opt(p.Nonce), CodeChallenge: opt(p.CodeChallenge),
		CodeChallengeMethod: opt(p.CodeChallengeMethod), Prompt: opt(p.Prompt), MaxAge: opt(p.MaxAge),
	})
	if err != nil {
		// Shown to the person, never redirected: the client could not be
		// trusted with the redirect.
		var se *service.Error
		if !errors.As(err, &se) {
			s.fail(w, r, err)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
		w.WriteHeader(se.Status)
		_, _ = fmt.Fprintf(w, `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Sign-in problem</title>`+
			`<body style="font:16px system-ui;max-width:32rem;margin:15vh auto;padding:0 1rem"><h1 style="font-size:1.25rem">This sign-in link can’t be used</h1><p>%s</p></body>`,
			html.EscapeString(se.Detail))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	// The target is a redirect URI matched exactly against the client's
	// registered list, or the project's admin-configured portal app URL.
	http.Redirect(w, r, to, http.StatusFound) //nolint:gosec // see above: never caller-chosen
}

// clientCredentials reads client authentication from HTTP Basic (RFC 6749
// §2.3.1, form-encoded) or the form, refusing both at once.
func clientCredentials(r *http.Request) (id, secret string, ok bool) {
	formID, formSecret := r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	if user, pass, basic := r.BasicAuth(); basic {
		if formSecret != "" {
			return "", "", false
		}
		uid, err1 := url.QueryUnescape(user)
		pw, err2 := url.QueryUnescape(pass)
		if err1 != nil || err2 != nil || (formID != "" && formID != uid) {
			return "", "", false
		}
		return uid, pw, true
	}
	return formID, formSecret, true
}

// oauthFail writes an RFC 6749 §5.2 error.
func (s *Server) oauthFail(w http.ResponseWriter, r *http.Request, err error) {
	var oe *service.OAuthError
	var se *service.Error
	switch {
	case errors.As(err, &oe):
	case errors.As(err, &se):
		oe = &service.OAuthError{Status: se.Status, Code: se.Code, Description: se.Detail}
		if se.RetryAfter > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(int(se.RetryAfter.Seconds())+1))
		}
	default:
		s.fail(w, r, err)
		return
	}
	if oe.Status == http.StatusUnauthorized {
		if oe.Code == "invalid_token" {
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		} else {
			w.Header().Set("WWW-Authenticate", `Basic realm="og-auth"`)
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, oe.Status, map[string]string{"error": oe.Code, "error_description": oe.Description})
}

func (s *Server) parseOAuthForm(w http.ResponseWriter, r *http.Request) bool {
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") || r.ParseForm() != nil {
		s.oauthFail(w, r, &service.OAuthError{Status: http.StatusBadRequest, Code: "invalid_request", Description: "Send an application/x-www-form-urlencoded body."})
		return false
	}
	return true
}

// Oauth2Token handles POST /oauth2/token.
func (s *Server) Oauth2Token(w http.ResponseWriter, r *http.Request) {
	if !s.parseOAuthForm(w, r) {
		return
	}
	id, secret, ok := clientCredentials(r)
	if !ok {
		s.oauthFail(w, r, &service.OAuthError{Status: http.StatusBadRequest, Code: "invalid_request", Description: "Authenticate the client one way only."})
		return
	}
	f := r.PostForm
	res, err := s.deps.Service.Token(r.Context(), s.meta(r), service.TokenRequest{
		GrantType: f.Get("grant_type"), Code: f.Get("code"), RedirectURI: f.Get("redirect_uri"),
		CodeVerifier: f.Get("code_verifier"), RefreshToken: f.Get("refresh_token"), Scope: f.Get("scope"), ClientID: id, ClientSecret: secret,
	})
	if err != nil {
		s.oauthFail(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) userInfo(w http.ResponseWriter, r *http.Request) {
	claims, err := s.deps.Service.UserInfo(r.Context(), bearer(r))
	if err != nil {
		s.oauthFail(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, claims)
}

// Oauth2UserInfo handles GET /oauth2/userinfo.
func (s *Server) Oauth2UserInfo(w http.ResponseWriter, r *http.Request) { s.userInfo(w, r) }

// Oauth2UserInfoPost handles POST /oauth2/userinfo.
func (s *Server) Oauth2UserInfoPost(w http.ResponseWriter, r *http.Request) { s.userInfo(w, r) }

// Oauth2Revoke handles POST /oauth2/revoke.
func (s *Server) Oauth2Revoke(w http.ResponseWriter, r *http.Request) {
	if !s.parseOAuthForm(w, r) {
		return
	}
	id, secret, ok := clientCredentials(r)
	if !ok {
		s.oauthFail(w, r, &service.OAuthError{Status: http.StatusBadRequest, Code: "invalid_request", Description: "Authenticate the client one way only."})
		return
	}
	if err := s.deps.Service.RevokeToken(r.Context(), s.meta(r), id, secret, r.PostForm.Get("token")); err != nil {
		s.oauthFail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusOK)
}

// GetAuthorizationRequest handles GET /v1/oauth2/requests/{request_id}.
func (s *Server) GetAuthorizationRequest(w http.ResponseWriter, r *http.Request, id string) {
	p, ok := s.user(w, r)
	if !ok {
		return
	}
	req, err := s.deps.Service.GetAuthorizationRequest(r.Context(), p, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	newScopes := req.NewScopes
	if newScopes == nil {
		newScopes = []string{}
	}
	writeJSON(w, http.StatusOK, api.AuthorizationRequest{
		ClientId: req.ClientID, ClientName: req.ClientName, Scopes: req.Scopes, NewScopes: newScopes,
		ConsentRequired: req.ConsentRequired, ReauthenticationRequired: req.ReauthRequired, MfaRequired: &req.MFARequired,
	})
}

// DecideAuthorizationRequest handles POST /v1/oauth2/requests/{request_id}/decision.
func (s *Server) DecideAuthorizationRequest(w http.ResponseWriter, r *http.Request, id string) {
	p, ok := s.user(w, r)
	if !ok {
		return
	}
	var req struct {
		Approve *bool `json:"approve"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	if req.Approve == nil {
		s.fail(w, r, errBadBody)
		return
	}
	to, err := s.deps.Service.DecideAuthorization(r.Context(), s.meta(r), p, id, *req.Approve)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"redirect_to": to})
}

// ListConnectedApps handles GET /v1/me/connected-apps.
func (s *Server) ListConnectedApps(w http.ResponseWriter, r *http.Request) {
	p, ok := s.user(w, r)
	if !ok {
		return
	}
	apps, err := s.deps.Service.ListConnectedApps(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := api.ConnectedAppList{Data: make([]api.ConnectedApp, len(apps))}
	for i, a := range apps {
		out.Data[i] = api.ConnectedApp{AppId: a.AppID, Name: a.Name, Scopes: a.Scopes, GrantedAt: a.GrantedAt}
	}
	writeJSON(w, http.StatusOK, out)
}

// DisconnectApp handles DELETE /v1/me/connected-apps/{app_id}.
func (s *Server) DisconnectApp(w http.ResponseWriter, r *http.Request, appID api.AppId) {
	p, ok := s.user(w, r)
	if !ok {
		return
	}
	if err := s.deps.Service.DisconnectApp(r.Context(), s.meta(r), p, appID); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) oidcSettings(st service.ProviderSettings) api.OIDCSettings {
	iss := s.deps.Service.Config.Issuer()
	out := api.OIDCSettings{PortalAppId: st.PortalAppID, Issuer: iss, DiscoveryUrl: iss + "/.well-known/openid-configuration", Hosted: &st.Hosted}
	if st.Hosted && st.PortalAppID != nil {
		u := iss + "/hosted/?app=" + st.PortalAppID.String()
		out.HostedUrl = &u
	}
	return out
}

// AdminGetOIDCSettings handles GET /v1/admin/oidc.
func (s *Server) AdminGetOIDCSettings(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.admin(w, r, service.ScopeAppsRead); !ok {
		return
	}
	st, err := s.deps.Service.AdminGetProviderSettings(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, s.oidcSettings(st))
}

// AdminSetOIDCSettings handles PUT /v1/admin/oidc.
func (s *Server) AdminSetOIDCSettings(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w, r, service.ScopeAppsWrite)
	if !ok {
		return
	}
	var req api.AdminSetOIDCSettingsJSONRequestBody
	if !s.decode(w, r, &req) {
		return
	}
	st, err := s.deps.Service.AdminSetProviderSettings(r.Context(), s.meta(r), a.Actor, service.ProviderSettings{PortalAppID: req.PortalAppId, Hosted: req.Hosted != nil && *req.Hosted})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, s.oidcSettings(st))
}

// AdminRotateClientSecret handles POST /v1/admin/apps/{app_id}/client-secret.
func (s *Server) AdminRotateClientSecret(w http.ResponseWriter, r *http.Request, appID api.AppId) {
	a, ok := s.admin(w, r, service.ScopeAppsWrite)
	if !ok {
		return
	}
	secret, err := s.deps.Service.AdminRotateClientSecret(r.Context(), s.meta(r), a.Actor, appID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]string{"client_secret": secret})
}

// FailSilentAuthorizationRequest handles POST /v1/oauth2/requests/{request_id}/silent-failure.
func (s *Server) FailSilentAuthorizationRequest(w http.ResponseWriter, r *http.Request, id string) {
	to, err := s.deps.Service.FailSilentAuthorization(r.Context(), s.meta(r), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"redirect_to": to})
}
