package httpapi

import (
	"context"
	"net/http"
	"regexp"

	"github.com/google/uuid"

	"github.com/og-auth/og-auth/server/internal/service"
)

// issuerPathRE matches /p/{slug} and anything below it.
var issuerPathRE = regexp.MustCompile(`^/p/([a-z0-9][a-z0-9-]{0,62})(/.*)?$`)

type issuerProjectKey struct{}

// issuerProject is the project whose issuer prefix the request came
// through, if any.
func issuerProject(r *http.Request) (uuid.UUID, bool) {
	id, ok := r.Context().Value(issuerProjectKey{}).(uuid.UUID)
	return id, ok
}

// issuerPrefix serves the whole API again under /p/{slug} for projects
// with their own issuer (GAP-022), scoped to that project: discovery and
// the JWKS describe its issuer, an app ID must be one of its apps, and a
// token must belong to it. Other slugs are not found.
func (s *Server) issuerPrefix(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.deps.Service == nil {
			next.ServeHTTP(w, r)
			return
		}
		// A project's custom domain: the whole host is the project's.
		if id, ok := s.deps.Service.DomainProject(r.Context(), r.Host); ok {
			next.ServeHTTP(w, r.WithContext(context.WithValue(service.WithProject(r.Context(), id), issuerProjectKey{}, id)))
			return
		}
		m := issuerPathRE.FindStringSubmatch(r.URL.Path)
		if m == nil {
			next.ServeHTTP(w, r)
			return
		}
		id, ok := s.deps.Service.IssuerProject(r.Context(), m[1])
		if !ok {
			writeProblem(w, r, http.StatusNotFound, "not_found", "")
			return
		}
		rest := m[2]
		if rest == "" {
			rest = "/"
		}
		r2 := r.Clone(context.WithValue(service.WithProject(r.Context(), id), issuerProjectKey{}, id))
		r2.URL.Path, r2.URL.RawPath = rest, ""
		r2.RequestURI = rest
		if r.URL.RawQuery != "" {
			r2.RequestURI += "?" + r.URL.RawQuery
		}
		next.ServeHTTP(w, r2)
	})
}

// prefixMismatch reports a caller from another project than the issuer
// prefix's.
func prefixMismatch(r *http.Request, project uuid.UUID) bool {
	if id, ok := issuerProject(r); ok && id != project {
		return true
	}
	return false
}
