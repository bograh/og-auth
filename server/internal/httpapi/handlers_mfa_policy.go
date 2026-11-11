package httpapi

import (
	"encoding/json"
	"net/http"

	"github.com/google/uuid"

	"github.com/og-auth/og-auth/server/internal/api"
	"github.com/og-auth/og-auth/server/internal/service"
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

// BeginRequiredPasskeyEnrollment handles POST /v1/mfa/enrollment/passkey.
func (s *Server) BeginRequiredPasskeyEnrollment(w http.ResponseWriter, r *http.Request) {
	var req struct {
		MFAToken string `json:"mfa_token"`
		Name     string `json:"name"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	o, err := s.deps.Service.BeginRequiredPasskeyEnrollment(r.Context(), s.meta(r), req.MFAToken, req.Name)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writePasskeyOptions(w, o)
}

// ConfirmRequiredPasskeyEnrollment handles POST /v1/mfa/enrollment/passkey/confirm.
func (s *Server) ConfirmRequiredPasskeyEnrollment(w http.ResponseWriter, r *http.Request) {
	var req struct {
		MFAToken    string          `json:"mfa_token"`
		ChallengeID string          `json:"challenge_id"`
		Credential  json.RawMessage `json:"credential"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	tokens, recovery, err := s.deps.Service.CompleteRequiredPasskeyEnrollment(r.Context(), s.meta(r), req.MFAToken, req.ChallengeID, req.Credential)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.writeEnrollmentComplete(w, tokens, recovery)
}

func (s *Server) writeEnrollmentComplete(w http.ResponseWriter, tokens *service.Tokens, recovery []string) {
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
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, body)
}
