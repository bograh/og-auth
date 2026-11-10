package httpapi

import (
	"encoding/json"
	"net/http"

	"github.com/og-auth/og-auth/server/internal/api"
)

// problemTypeBase prefixes RFC 9457 problem type URIs.
const problemTypeBase = "https://og-auth.dev/problems/"

// writeProblem sends an RFC 9457 Problem Details response. detail must be
// safe to show to an unauthenticated caller.
func writeProblem(w http.ResponseWriter, r *http.Request, status int, code, detail string) {
	p := api.Problem{
		Type:   problemTypeBase + code,
		Title:  http.StatusText(status),
		Status: status,
		Code:   &code,
	}
	if detail != "" {
		p.Detail = &detail
	}
	if id := RequestIDFrom(r.Context()); id != "" {
		p.RequestId = &id
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(p)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
