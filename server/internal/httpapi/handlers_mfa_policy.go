package httpapi

import (
	"net/http"

	"github.com/google/uuid"

	"github.com/og-auth/og-auth/server/internal/api"
)

// BeginRequiredMfaEnrollment handles POST /v1/mfa/enrollment/totp.
func (s *Server) BeginRequiredMfaEnrollment(w http.ResponseWriter, r *http.Request) {
	var req struct {
		MFAToken string `json:"mfa_token"`
		Name     string `json:"name"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	e, err := s.deps.Service.BeginRequiredMFAEnrollment(r.Context(), s.meta(r), req.MFAToken, req.Name)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, api.TotpEnrollment{FactorId: e.FactorID, Secret: e.Secret, OtpauthUri: e.OTPAuthURI})
}

// ConfirmRequiredMfaEnrollment handles POST /v1/mfa/enrollment/totp/confirm.
func (s *Server) ConfirmRequiredMfaEnrollment(w http.ResponseWriter, r *http.Request) {
	var req struct {
		MFAToken string    `json:"mfa_token"`
		FactorID uuid.UUID `json:"factor_id"`
		Code     string    `json:"code"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	tokens, recovery, err := s.deps.Service.CompleteRequiredMFAEnrollment(r.Context(), s.meta(r), req.MFAToken, req.FactorID, req.Code)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	body := api.MfaEnrollmentComplete{
		Status: api.MfaEnrollmentCompleteStatusAuthenticated, AccessToken: tokens.AccessToken, TokenType: "Bearer",
		ExpiresIn: tokens.ExpiresIn, SessionId: tokens.SessionID, RecoveryCodes: recovery,
	}
	if body.RecoveryCodes == nil {
		body.RecoveryCodes = []string{}
	}
	if tokens.CookieMode {
		s.setRefreshCookie(w, tokens.RefreshToken, tokens.RefreshExpiresAt)
	} else {
		body.RefreshToken = &tokens.RefreshToken
	}
	writeJSON(w, http.StatusOK, body)
}
