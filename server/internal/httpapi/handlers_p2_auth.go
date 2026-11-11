package httpapi

import (
	"encoding/json"
	"net/http"

	"github.com/google/uuid"

	"github.com/og-auth/og-auth/server/internal/api"
	"github.com/og-auth/og-auth/server/internal/service"
)

// writeSignIn answers with tokens, an MFA challenge, or an enrollment
// challenge when a policy requires a second factor the user lacks.
func (s *Server) writeSignIn(w http.ResponseWriter, res *service.SignInResult) {
	if res.MFA != nil {
		factors := make([]api.MfaFactorType, len(res.MFA.Factors))
		for i, f := range res.MFA.Factors {
			factors[i] = api.MfaFactorType(f)
		}
		writeJSON(w, http.StatusOK, api.MfaRequired{Status: api.MfaRequiredStatusMfaRequired, MfaToken: res.MFA.Token, Factors: factors})
		return
	}
	if res.MFAEnrollment != nil {
		writeJSON(w, http.StatusOK, api.MfaEnrollmentRequired{Status: api.MfaEnrollmentRequiredStatusMfaEnrollmentRequired, MfaToken: res.MFAEnrollment.Token})
		return
	}
	s.writeTokens(w, res.Tokens)
}

func writePasskeyOptions(w http.ResponseWriter, o *service.PasskeyOptions) {
	writeJSON(w, http.StatusOK, map[string]any{"challenge_id": o.ChallengeID, "options": o.Options})
}

type passkeyBody struct {
	ChallengeID string          `json:"challenge_id"`
	Credential  json.RawMessage `json:"credential"`
}

// RequestMagicLink handles POST /v1/signin/magic-link.
func (s *Server) RequestMagicLink(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AppID uuid.UUID `json:"app_id"`
		Email string    `json:"email"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	if err := s.deps.Service.RequestMagicLink(r.Context(), s.meta(r), req.AppID, req.Email); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusAccepted, accepted)
}

// VerifyMagicLink handles POST /v1/signin/magic-link/verify.
func (s *Server) VerifyMagicLink(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AppID uuid.UUID `json:"app_id"`
		Token string    `json:"token"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	res, err := s.deps.Service.SignInMagicLink(r.Context(), s.meta(r), req.AppID, req.Token)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.writeSignIn(w, res)
}

// BeginPasskeySignIn handles POST /v1/webauthn/login/begin.
func (s *Server) BeginPasskeySignIn(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AppID uuid.UUID `json:"app_id"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	o, err := s.deps.Service.BeginPasskeySignIn(r.Context(), s.meta(r), req.AppID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writePasskeyOptions(w, o)
}

// FinishPasskeySignIn handles POST /v1/webauthn/login/finish.
func (s *Server) FinishPasskeySignIn(w http.ResponseWriter, r *http.Request) {
	var req passkeyBody
	if !s.decode(w, r, &req) {
		return
	}
	res, err := s.deps.Service.FinishPasskeySignIn(r.Context(), s.meta(r), req.ChallengeID, req.Credential)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.writeSignIn(w, res)
}

// BeginPasskeyMfa handles POST /v1/mfa/challenge/webauthn.
func (s *Server) BeginPasskeyMfa(w http.ResponseWriter, r *http.Request) {
	var req struct {
		MFAToken string `json:"mfa_token"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	o, err := s.deps.Service.BeginPasskeyMFA(r.Context(), req.MFAToken)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writePasskeyOptions(w, o)
}

// BeginPasskeyRegistration handles POST /v1/webauthn/register/begin.
func (s *Server) BeginPasskeyRegistration(w http.ResponseWriter, r *http.Request) {
	p, ok := s.user(w, r)
	if !ok {
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	if !s.decodeOptional(w, r, &req) {
		return
	}
	o, err := s.deps.Service.BeginPasskeyRegistration(r.Context(), p, req.Name)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writePasskeyOptions(w, o)
}

// FinishPasskeyRegistration handles POST /v1/webauthn/register/finish.
func (s *Server) FinishPasskeyRegistration(w http.ResponseWriter, r *http.Request) {
	p, ok := s.user(w, r)
	if !ok {
		return
	}
	var req passkeyBody
	if !s.decode(w, r, &req) {
		return
	}
	factor, codes, err := s.deps.Service.FinishPasskeyRegistration(r.Context(), s.meta(r), p, req.ChallengeID, req.Credential)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := api.TotpConfirmation{Factor: toFactor(factor)}
	if codes != nil {
		out.RecoveryCodes = &codes
	}
	writeJSON(w, http.StatusOK, out)
}

// Reauthenticate handles POST /v1/me/reauthenticate.
func (s *Server) Reauthenticate(w http.ResponseWriter, r *http.Request) {
	p, ok := s.user(w, r)
	if !ok {
		return
	}
	var req struct {
		Method   string `json:"method"`
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	tokens, err := s.deps.Service.Reauthenticate(r.Context(), s.meta(r), p, service.ReauthInput{Method: req.Method, Password: req.Password, Code: req.Code})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.writeTokens(w, tokens)
}

// ListMyIdentities handles GET /v1/me/identities.
func (s *Server) ListMyIdentities(w http.ResponseWriter, r *http.Request) {
	p, ok := s.user(w, r)
	if !ok {
		return
	}
	ids, err := s.deps.Service.ListIdentities(r.Context(), p.User.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := api.IdentityList{Data: make([]api.Identity, len(ids))}
	for i, id := range ids {
		out.Data[i] = api.Identity{Id: id.ID, Provider: id.Provider, ProviderEmail: id.ProviderEmail, CreatedAt: id.CreatedAt}
	}
	writeJSON(w, http.StatusOK, out)
}

// UnlinkMyIdentity handles DELETE /v1/me/identities/{identity_id}.
func (s *Server) UnlinkMyIdentity(w http.ResponseWriter, r *http.Request, id api.IdentityId) {
	p, ok := s.user(w, r)
	if !ok {
		return
	}
	if err := s.deps.Service.UnlinkIdentity(r.Context(), s.meta(r), p, id); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// LinkMyIdentity handles POST /v1/me/identities/{provider}/link.
func (s *Server) LinkMyIdentity(w http.ResponseWriter, r *http.Request, provider api.Provider) {
	p, ok := s.user(w, r)
	if !ok {
		return
	}
	var req struct {
		RedirectURI string `json:"redirect_uri"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	target, err := s.deps.Service.BeginLinkIdentity(r.Context(), s.meta(r), p, provider, req.RedirectURI)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"authorization_url": target})
}

// ListMyOrganizations handles GET /v1/me/organizations.
func (s *Server) ListMyOrganizations(w http.ResponseWriter, r *http.Request) {
	p, ok := s.user(w, r)
	if !ok {
		return
	}
	orgs, err := s.deps.Service.ListMyOrganizations(r.Context(), p.User.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := api.MyOrganizationList{Data: make([]api.MyOrganization, len(orgs))}
	for i, o := range orgs {
		out.Data[i] = api.MyOrganization{Organization: toOrg(o.Org), Role: o.Role}
	}
	writeJSON(w, http.StatusOK, out)
}

// SwitchMyOrganization handles PUT /v1/me/organization.
func (s *Server) SwitchMyOrganization(w http.ResponseWriter, r *http.Request) {
	p, ok := s.user(w, r)
	if !ok {
		return
	}
	var req struct {
		OrgID *uuid.UUID `json:"org_id"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	tokens, err := s.deps.Service.SwitchOrganization(r.Context(), s.meta(r), p, req.OrgID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// Access token only: the session's refresh token is unchanged.
	writeJSON(w, http.StatusOK, api.AuthTokens{Status: api.AuthTokensStatusAuthenticated, AccessToken: tokens.AccessToken, TokenType: "Bearer",
		ExpiresIn: tokens.ExpiresIn, SessionId: tokens.SessionID})
}

// AcceptInvitation handles POST /v1/me/invitations/accept.
func (s *Server) AcceptInvitation(w http.ResponseWriter, r *http.Request) {
	p, ok := s.user(w, r)
	if !ok {
		return
	}
	var req struct {
		Token string `json:"token"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	org, err := s.deps.Service.AcceptInvitation(r.Context(), s.meta(r), p, req.Token)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toOrg(org))
}

// ExportMyData handles GET /v1/me/export.
func (s *Server) ExportMyData(w http.ResponseWriter, r *http.Request) {
	p, ok := s.user(w, r)
	if !ok {
		return
	}
	data, err := s.deps.Service.ExportPersonalData(r.Context(), p.User.ID, true)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="my-data.json"`)
	writeJSON(w, http.StatusOK, data)
}
