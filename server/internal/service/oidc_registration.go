package service

import (
	"context"
	"errors"
	"net/http"
	"strings"
)

// Dynamic client registration (RFC 7591), for tools that register relying
// parties themselves. Registration is not open: it needs an initial access
// token, which is an Admin API key with apps:write. Clients are managed
// afterwards through the Admin API (there is no RFC 7592 endpoint).

// ClientRegistration is an RFC 7591 registration request.
type ClientRegistration struct {
	RedirectURIs            []string `json:"redirect_uris"`
	ClientName              string   `json:"client_name"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	SubjectType             string   `json:"subject_type"`
	PostLogoutRedirectURIs  []string `json:"post_logout_redirect_uris"`
	BackchannelLogoutURI    string   `json:"backchannel_logout_uri"`
}

// RegisteredClient is the RFC 7591 response.
type RegisteredClient struct {
	ClientID                string   `json:"client_id"`
	ClientSecret            string   `json:"client_secret,omitempty"`
	ClientIDIssuedAt        int64    `json:"client_id_issued_at"`
	ClientSecretExpiresAt   *int64   `json:"client_secret_expires_at,omitempty"`
	ClientName              string   `json:"client_name"`
	RedirectURIs            []string `json:"redirect_uris"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	SubjectType             string   `json:"subject_type"`
	PostLogoutRedirectURIs  []string `json:"post_logout_redirect_uris"`
	BackchannelLogoutURI    string   `json:"backchannel_logout_uri,omitempty"`
}

func regError(code, desc string) *OAuthError { return oauthErr(http.StatusBadRequest, code, desc) }

// RegisterClient creates a relying party from an RFC 7591 request.
func (s *Service) RegisterClient(ctx context.Context, meta RequestMeta, initialToken string, in ClientRegistration) (*RegisteredClient, error) {
	admin, err := s.AuthenticateAdmin(ctx, initialToken)
	if err != nil || !admin.apiKey || !admin.Can(ScopeAppsWrite) {
		return nil, oauthErr(http.StatusUnauthorized, "invalid_token", "Registration needs an initial access token: an API key with apps:write.")
	}
	ctx, err = s.ScopeAdmin(ctx, admin, "")
	if err != nil {
		return nil, oauthErr(http.StatusUnauthorized, "invalid_token", "The initial access token can't register clients here.")
	}
	method := in.TokenEndpointAuthMethod
	if method == "" {
		method = "client_secret_basic"
	}
	if method != "client_secret_basic" && method != "client_secret_post" && method != "none" {
		return nil, regError("invalid_client_metadata", "token_endpoint_auth_method must be client_secret_basic, client_secret_post or none.")
	}
	for _, g := range in.GrantTypes {
		if g != "authorization_code" && g != "refresh_token" {
			return nil, regError("invalid_client_metadata", "Only the authorization_code and refresh_token grants are available.")
		}
	}
	for _, r := range in.ResponseTypes {
		if r != "code" {
			return nil, regError("invalid_client_metadata", "Only response_type code is available.")
		}
	}
	if len(in.RedirectURIs) == 0 {
		return nil, regError("invalid_redirect_uri", "Register at least one redirect URI.")
	}
	name := strings.TrimSpace(in.ClientName)
	if name == "" {
		name = "Registered client"
	}
	appType := appTypeOIDC
	app, err := s.AdminCreateApp(ctx, meta, admin.Actor, AppInput{Name: &name, Type: &appType, RedirectURIs: in.RedirectURIs})
	var verr *Error
	if errors.As(err, &verr) {
		code := "invalid_client_metadata"
		if len(verr.Fields) > 0 && verr.Fields[0].Field == "redirect_uris" {
			code = "invalid_redirect_uri"
		}
		return nil, regError(code, describe(verr))
	} else if err != nil {
		return nil, err
	}
	opts := OIDCClientOptions{SubjectType: in.SubjectType, PostLogoutRedirectURIs: in.PostLogoutRedirectURIs}
	if in.BackchannelLogoutURI != "" {
		opts.BackchannelLogoutURI = &in.BackchannelLogoutURI
	}
	saved, err := s.AdminSetOIDCClientOptions(ctx, meta, admin.Actor, app.ID, opts)
	if err != nil {
		_ = s.AdminDeleteApp(ctx, meta, admin.Actor, app.ID)
		if errors.As(err, &verr) {
			return nil, regError("invalid_client_metadata", describe(verr))
		}
		return nil, err
	}
	out := &RegisteredClient{ClientID: app.ID.String(), ClientIDIssuedAt: app.CreatedAt.Unix(), ClientName: app.Name,
		RedirectURIs: app.RedirectUris, TokenEndpointAuthMethod: method, GrantTypes: []string{"authorization_code", "refresh_token"},
		ResponseTypes: []string{"code"}, SubjectType: saved.SubjectType, PostLogoutRedirectURIs: saved.PostLogoutRedirectURIs}
	if saved.BackchannelLogoutURI != nil {
		out.BackchannelLogoutURI = *saved.BackchannelLogoutURI
	}
	if method != "none" {
		secret, err := s.AdminRotateClientSecret(ctx, meta, admin.Actor, app.ID)
		if err != nil {
			return nil, err
		}
		never := int64(0)
		out.ClientSecret, out.ClientSecretExpiresAt = secret, &never
	}
	s.audit(ctx, meta, auditEntry{Actor: admin.Actor, Action: "oauth.client_registered", TargetType: "app", TargetID: app.ID.String(),
		Details: map[string]any{"auth_method": method}})
	return out, nil
}

func describe(e *Error) string {
	if len(e.Fields) > 0 {
		return e.Fields[0].Field + ": " + e.Fields[0].Message
	}
	return e.Detail
}
