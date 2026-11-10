package httpapi

import (
	"net/http"

	"github.com/og-auth/og-auth/server/internal/api"
	"github.com/og-auth/og-auth/server/internal/db/dbgen"
	"github.com/og-auth/og-auth/server/internal/service"
)

var errBadBody = &service.Error{Status: http.StatusBadRequest, Code: "invalid_request", Detail: "A field has the wrong type."}

func (s *Server) writeMe(w http.ResponseWriter, r *http.Request, u dbgen.User) {
	mfa, err := s.deps.Service.MFAEnabled(r.Context(), u.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toUser(u, mfa))
}

// GetMe handles GET /v1/me.
func (s *Server) GetMe(w http.ResponseWriter, r *http.Request) {
	if p, ok := s.user(w, r); ok {
		s.writeMe(w, r, p.User)
	}
}

// UpdateMe handles PATCH /v1/me.
func (s *Server) UpdateMe(w http.ResponseWriter, r *http.Request) {
	p, ok := s.user(w, r)
	if !ok {
		return
	}
	var body patch
	if !s.decode(w, r, &body) {
		return
	}
	var in service.ProfileUpdate
	var ok1, ok2, ok3, ok4 bool
	in.Phone, ok1 = body.str("phone")
	in.DisplayName, ok2 = body.str("display_name")
	in.AvatarURL, ok3 = body.str("avatar_url")
	in.Locale, ok4 = body.str("locale")
	if !ok1 || !ok2 || !ok3 || !ok4 {
		s.fail(w, r, errBadBody)
		return
	}
	limits := map[string]struct {
		v   **string
		max int
	}{"phone": {in.Phone, 32}, "display_name": {in.DisplayName, 200}, "avatar_url": {in.AvatarURL, 2048}, "locale": {in.Locale, 35}}
	for field, l := range limits {
		if l.v != nil && *l.v != nil && len(**l.v) > l.max {
			s.fail(w, r, &service.Error{Status: http.StatusUnprocessableEntity, Code: "validation_failed", Detail: "Some fields are invalid.",
				Fields: []service.FieldError{{Field: field, Message: "That value is too long."}}})
			return
		}
	}
	user, err := s.deps.Service.UpdateProfile(r.Context(), s.meta(r), p, in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.writeMe(w, r, user)
}

// DeleteMe handles DELETE /v1/me.
func (s *Server) DeleteMe(w http.ResponseWriter, r *http.Request) {
	p, ok := s.user(w, r)
	if !ok {
		return
	}
	if err := s.deps.Service.DeleteAccount(r.Context(), s.meta(r), p); err != nil {
		s.fail(w, r, err)
		return
	}
	s.clearRefreshCookie(w)
	w.WriteHeader(http.StatusNoContent)
}

// ChangeMyPassword handles POST /v1/me/password.
func (s *Server) ChangeMyPassword(w http.ResponseWriter, r *http.Request) {
	p, ok := s.user(w, r)
	if !ok {
		return
	}
	var req struct {
		Current string `json:"current_password"`
		New     string `json:"new_password"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	if err := s.deps.Service.ChangePassword(r.Context(), s.meta(r), p, req.Current, req.New); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ChangeMyEmail handles POST /v1/me/email.
func (s *Server) ChangeMyEmail(w http.ResponseWriter, r *http.Request) {
	p, ok := s.user(w, r)
	if !ok {
		return
	}
	var req struct {
		NewEmail string `json:"new_email"`
		Current  string `json:"current_password"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	if err := s.deps.Service.ChangeEmail(r.Context(), s.meta(r), p, req.NewEmail, req.Current); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusAccepted, accepted)
}

// ListMySessions handles GET /v1/me/sessions.
func (s *Server) ListMySessions(w http.ResponseWriter, r *http.Request) {
	p, ok := s.user(w, r)
	if !ok {
		return
	}
	sessions, err := s.deps.Service.ListSessions(r.Context(), p.User.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toSessionList(sessions, p.Session.ID))
}

// RevokeMySessions handles DELETE /v1/me/sessions.
func (s *Server) RevokeMySessions(w http.ResponseWriter, r *http.Request, params api.RevokeMySessionsParams) {
	p, ok := s.user(w, r)
	if !ok {
		return
	}
	keep := params.Except != nil && *params.Except == api.Current
	if err := s.deps.Service.RevokeOwnSessions(r.Context(), s.meta(r), p, keep); err != nil {
		s.fail(w, r, err)
		return
	}
	if !keep {
		s.clearRefreshCookie(w)
	}
	w.WriteHeader(http.StatusNoContent)
}

// RevokeMySession handles DELETE /v1/me/sessions/{sid}.
func (s *Server) RevokeMySession(w http.ResponseWriter, r *http.Request, sid api.SessionId) {
	p, ok := s.user(w, r)
	if !ok {
		return
	}
	if err := s.deps.Service.RevokeOwnSession(r.Context(), s.meta(r), p, sid); err != nil {
		s.fail(w, r, err)
		return
	}
	if sid == p.Session.ID {
		s.clearRefreshCookie(w)
	}
	w.WriteHeader(http.StatusNoContent)
}

// ListMyMfaFactors handles GET /v1/me/mfa.
func (s *Server) ListMyMfaFactors(w http.ResponseWriter, r *http.Request) {
	p, ok := s.user(w, r)
	if !ok {
		return
	}
	factors, err := s.deps.Service.ListFactors(r.Context(), p.User.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := api.MfaFactorList{Data: make([]api.MfaFactor, len(factors))}
	for i, f := range factors {
		out.Data[i] = toFactor(f)
	}
	writeJSON(w, http.StatusOK, out)
}

// EnrollTotp handles POST /v1/me/mfa/totp.
func (s *Server) EnrollTotp(w http.ResponseWriter, r *http.Request) {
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
	e, err := s.deps.Service.EnrollTOTP(r.Context(), s.meta(r), p, req.Name)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, api.TotpEnrollment{FactorId: e.FactorID, Secret: e.Secret, OtpauthUri: e.OTPAuthURI})
}

// ConfirmTotp handles POST /v1/me/mfa/totp/{factor_id}/confirm.
func (s *Server) ConfirmTotp(w http.ResponseWriter, r *http.Request, factorID api.FactorId) {
	p, ok := s.user(w, r)
	if !ok {
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	factor, codes, err := s.deps.Service.ConfirmTOTP(r.Context(), s.meta(r), p, factorID, req.Code)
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

// RegenerateRecoveryCodes handles POST /v1/me/mfa/recovery-codes.
func (s *Server) RegenerateRecoveryCodes(w http.ResponseWriter, r *http.Request) {
	p, ok := s.user(w, r)
	if !ok {
		return
	}
	codes, err := s.deps.Service.RegenerateRecoveryCodes(r.Context(), s.meta(r), p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, api.RecoveryCodes{RecoveryCodes: codes})
}

// DeleteMyMfaFactor handles DELETE /v1/me/mfa/{factor_id}.
func (s *Server) DeleteMyMfaFactor(w http.ResponseWriter, r *http.Request, factorID api.FactorId) {
	p, ok := s.user(w, r)
	if !ok {
		return
	}
	if err := s.deps.Service.DeleteFactor(r.Context(), s.meta(r), p, factorID); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
