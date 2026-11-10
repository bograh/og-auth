package httpapi

import (
	"net/http"

	"github.com/google/uuid"
)

// One-time sign-in codes by email or SMS (AUTH-5).

// RequestSignInCode handles POST /v1/signin/code.
func (s *Server) RequestSignInCode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AppID uuid.UUID `json:"app_id"`
		Email string    `json:"email"`
		Phone string    `json:"phone"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	token, err := s.deps.Service.RequestSignInCode(r.Context(), s.meta(r), req.AppID, req.Email, req.Phone)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"code_token": token})
}

// VerifySignInCode handles POST /v1/signin/code/verify.
func (s *Server) VerifySignInCode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AppID     uuid.UUID `json:"app_id"`
		CodeToken string    `json:"code_token"`
		Code      string    `json:"code"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	res, err := s.deps.Service.VerifySignInCode(r.Context(), s.meta(r), req.AppID, req.CodeToken, req.Code)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.writeSignIn(w, res)
}

// StartPhoneVerification handles POST /v1/me/phone.
func (s *Server) StartPhoneVerification(w http.ResponseWriter, r *http.Request) {
	p, ok := s.user(w, r)
	if !ok {
		return
	}
	var req struct {
		Phone string `json:"phone"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	token, err := s.deps.Service.StartPhoneVerification(r.Context(), s.meta(r), p, req.Phone)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"code_token": token})
}

// ConfirmPhoneVerification handles POST /v1/me/phone/verify.
func (s *Server) ConfirmPhoneVerification(w http.ResponseWriter, r *http.Request) {
	p, ok := s.user(w, r)
	if !ok {
		return
	}
	var req struct {
		CodeToken string `json:"code_token"`
		Code      string `json:"code"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	u, err := s.deps.Service.ConfirmPhoneVerification(r.Context(), s.meta(r), p, req.CodeToken, req.Code)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.writeMe(w, r, u)
}
