// Package httpapi wires the HTTP router and implements the API handlers.
package httpapi

import (
	"context"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"

	"github.com/og-auth/og-auth/server/internal/api"
	"github.com/og-auth/og-auth/server/internal/metrics"
	"github.com/og-auth/og-auth/server/internal/revocation"
	"github.com/og-auth/og-auth/server/internal/service"
	"github.com/og-auth/og-auth/server/internal/telemetry"
)

// readinessTimeout bounds each dependency check behind /readyz.
const readinessTimeout = 2 * time.Second

// jwksCacheControl lets resource servers and CDNs cache the key set. Safe to
// cache because the successor key is published well before it signs.
const jwksCacheControl = "public, max-age=300, must-revalidate"

// Pinger reports whether a dependency is reachable.
type Pinger interface {
	Ping(ctx context.Context) error
}

// PingerFunc adapts a function to Pinger.
type PingerFunc func(ctx context.Context) error

// Ping implements Pinger.
func (f PingerFunc) Ping(ctx context.Context) error { return f(ctx) }

// KeySet provides the public signing keys.
type KeySet interface {
	JWKSFor(ctx context.Context, ring uuid.UUID) (*jose.JSONWebKeySet, error)
}

// Deps are the collaborators the HTTP layer needs.
type Deps struct {
	Logger   *slog.Logger
	Postgres Pinger
	Redis    Pinger
	Keys     KeySet
	Service  *service.Service
	Hub      *revocation.Hub
	// HSTS enables Strict-Transport-Security; set in production.
	HSTS bool
	// PublicURL is the server's external base URL (the issuer).
	PublicURL string
	// CookieSameSite is "lax" or "strict".
	CookieSameSite string
	TrustedProxies []netip.Prefix
	// Dashboard serves the admin dashboard under /dashboard. May be nil.
	Dashboard http.Handler
	// Hosted serves the hosted sign-in pages under /hosted. May be nil.
	Hosted http.Handler
	// Landing serves the landing page at /. May be nil (then / is a 404).
	Landing http.Handler
	// Shutdown is closed when the server starts shutting down, so
	// long-lived streams end promptly. May be nil.
	Shutdown <-chan struct{}
}

// Server implements api.ServerInterface. Endpoints that are specified but
// not built yet answer 501 through the embedded api.Unimplemented.
type Server struct {
	api.Unimplemented
	deps           Deps
	trustedProxies []netip.Prefix
	secureCookies  bool
	sameSite       http.SameSite
	ownOrigin      string
	origins        originCache
	shutdown       <-chan struct{}
}

var _ api.ServerInterface = (*Server)(nil)

// NewHandler returns the fully wired HTTP handler.
func NewHandler(deps Deps) http.Handler {
	s := &Server{deps: deps, trustedProxies: deps.TrustedProxies, sameSite: http.SameSiteLaxMode, shutdown: deps.Shutdown}
	if deps.CookieSameSite == "strict" {
		s.sameSite = http.SameSiteStrictMode
	}
	if u, err := url.Parse(deps.PublicURL); err == nil && u.Host != "" {
		s.ownOrigin = u.Scheme + "://" + u.Host
		// Secure cookies (and the __Host- prefix) need https.
		s.secureCookies = u.Scheme == "https"
	}
	r := chi.NewRouter()
	r.Use(telemetry.RouteName)
	r.Use(requestID, accessLog(deps.Logger), recoverer(deps.Logger), securityHeaders(deps.HSTS), s.cors, limitBody, s.authContext)
	r.NotFound(func(w http.ResponseWriter, r *http.Request) {
		writeProblem(w, r, http.StatusNotFound, "not_found", "")
	})
	r.MethodNotAllowed(func(w http.ResponseWriter, r *http.Request) {
		writeProblem(w, r, http.StatusMethodNotAllowed, "method_not_allowed", "")
	})
	if deps.Hosted != nil {
		r.Handle("/hosted", deps.Hosted)
		r.Handle("/hosted/*", deps.Hosted)
	}
	if deps.Landing != nil {
		r.Handle("/", deps.Landing)
	}
	if deps.Dashboard != nil {
		r.Handle("/dashboard", deps.Dashboard)
		r.Handle("/dashboard/*", deps.Dashboard)
	}
	return s.issuerPrefix(api.HandlerWithOptions(s, api.ChiServerOptions{
		BaseRouter: r,
		ErrorHandlerFunc: func(w http.ResponseWriter, r *http.Request, _ error) {
			// Parameter binding errors can echo caller input; keep it generic.
			writeProblem(w, r, http.StatusBadRequest, "invalid_request", "A request parameter is missing or malformed.")
		},
	}))
}

// GetHealthz is the liveness probe: no dependency checks.
func (s *Server) GetHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, api.Health{Status: "ok"})
}

// GetReadyz is the readiness probe: PostgreSQL and Redis must be reachable.
// Failure reasons are logged, never returned, since probes are unauthenticated.
func (s *Server) GetReadyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), readinessTimeout)
	defer cancel()

	var pgErr, redisErr error
	var wg sync.WaitGroup
	timed := func(name string, p Pinger) error {
		start := time.Now()
		err := p.Ping(ctx)
		metrics.DependencyLatency.WithLabelValues(name).Observe(time.Since(start).Seconds())
		return err
	}
	wg.Go(func() { pgErr = timed("postgres", s.deps.Postgres) })
	wg.Go(func() { redisErr = timed("redis", s.deps.Redis) })
	wg.Wait()

	body := api.Readiness{Status: api.ReadinessStatusOk}
	body.Checks.Postgres, body.Checks.Redis = api.CheckStatusOk, api.CheckStatusOk
	status := http.StatusOK
	if pgErr != nil {
		body.Checks.Postgres = api.CheckStatusFail
		s.deps.Logger.WarnContext(r.Context(), "readiness: postgres unreachable", slog.Any("err", pgErr))
	}
	if redisErr != nil {
		body.Checks.Redis = api.CheckStatusFail
		s.deps.Logger.WarnContext(r.Context(), "readiness: redis unreachable", slog.Any("err", redisErr))
	}
	if pgErr != nil || redisErr != nil {
		body.Status = api.ReadinessStatusUnavailable
		status = http.StatusServiceUnavailable
	}
	writeJSON(w, status, body)
}

// GetJwks serves the public signing keys.
func (s *Server) GetJwks(w http.ResponseWriter, r *http.Request) {
	// At a project's own issuer (/p/{slug}), that project's ring.
	ring := uuid.Nil
	if s.deps.Service != nil {
		ring = s.deps.Service.JWKSRing(r.Context())
	}
	set, err := s.deps.Keys.JWKSFor(r.Context(), ring)
	if err != nil {
		s.deps.Logger.ErrorContext(r.Context(), "jwks: load keys", slog.Any("err", err))
		writeProblem(w, r, http.StatusServiceUnavailable, "keys_unavailable", "")
		return
	}
	w.Header().Set("Cache-Control", jwksCacheControl)
	writeJSON(w, http.StatusOK, set)
}

// GetJwksV1 is the versioned alias of GetJwks.
func (s *Server) GetJwksV1(w http.ResponseWriter, r *http.Request) { s.GetJwks(w, r) }
