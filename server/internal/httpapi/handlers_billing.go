package httpapi

import (
	"errors"
	"io"
	"net/http"

	"github.com/og-auth/og-auth/server/internal/api"
)

// AdminStartWorkspaceCheckout handles POST /v1/admin/workspace/billing/checkout.
func (s *Server) AdminStartWorkspaceCheckout(w http.ResponseWriter, r *http.Request) {
	a, ok := s.adminAny(w, r)
	if !ok {
		return
	}
	url, err := s.deps.Service.StartCheckout(r.Context(), s.meta(r), a)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, api.BillingSession{Url: url})
}

// AdminOpenBillingPortal handles POST /v1/admin/workspace/billing/portal.
func (s *Server) AdminOpenBillingPortal(w http.ResponseWriter, r *http.Request) {
	a, ok := s.adminAny(w, r)
	if !ok {
		return
	}
	url, err := s.deps.Service.OpenBillingPortal(r.Context(), s.meta(r), a)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, api.BillingSession{Url: url})
}

// ReceiveStripeWebhook handles POST /v1/billing/stripe/webhook. Public: the
// Stripe-Signature header authenticates it, so there's no session and no
// CSRF check. The signature covers the raw bytes, so the body is read as
// is, never decoded and re-encoded, and never logged.
func (s *Server) ReceiveStripeWebhook(w http.ResponseWriter, r *http.Request, params api.ReceiveStripeWebhookParams) {
	payload, err := io.ReadAll(r.Body) // capped by limitBody
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeProblem(w, r, http.StatusRequestEntityTooLarge, "request_too_large", "The request body is too large.")
			return
		}
		writeProblem(w, r, http.StatusBadRequest, "invalid_request", "The request body could not be read.")
		return
	}
	signature := ""
	if params.StripeSignature != nil {
		signature = *params.StripeSignature
	}
	if err := s.deps.Service.HandleStripeWebhook(r.Context(), s.meta(r), payload, signature); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, api.BillingWebhookReceipt{Received: true})
}
