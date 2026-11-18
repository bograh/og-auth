package httpapi

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/og-auth/og-auth/server/internal/api"
	"github.com/og-auth/og-auth/server/internal/secrettoken"
	"github.com/og-auth/og-auth/server/internal/service"
)

const (
	headerCSRF = "X-CSRF-Token"
	// originsCacheTTL bounds how stale the CORS allowlist may be after an
	// app's allowed origins change.
	originsCacheTTL = 15 * time.Second
)

// fail renders an error. A *service.Error is shown to the caller; anything
// else is logged and reported as an opaque 500.
func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error) {
	var se *service.Error
	if !errors.As(err, &se) {
		if errors.Is(err, context.Canceled) {
			return // client went away
		}
		s.deps.Logger.ErrorContext(r.Context(), "request failed",
			slog.String("request_id", RequestIDFrom(r.Context())), slog.Any("err", err))
		writeProblem(w, r, http.StatusInternalServerError, "internal_error", "")
		return
	}
	p := api.Problem{
		Type: problemTypeBase + se.Code, Title: http.StatusText(se.Status), Status: se.Status, Code: &se.Code,
	}
	if se.Detail != "" {
		p.Detail = &se.Detail
	}
	if id := RequestIDFrom(r.Context()); id != "" {
		p.RequestId = &id
	}
	if len(se.Fields) > 0 {
		fields := make([]api.FieldError, len(se.Fields))
		for i, f := range se.Fields {
			fields[i] = api.FieldError{Field: f.Field, Message: f.Message}
		}
		p.Errors = &fields
	}
	if se.RetryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(se.RetryAfter.Round(time.Second).Seconds())))
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(se.Status)
	_ = json.NewEncoder(w).Encode(p)
}

// decode reads a JSON request body into v. It reports false after writing a
// 400/413/415 problem response.
func (s *Server) decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if ct := r.Header.Get("Content-Type"); ct != "" {
		if mt, _, err := mime.ParseMediaType(ct); err != nil || mt != "application/json" {
			writeProblem(w, r, http.StatusUnsupportedMediaType, "unsupported_media_type", "Send the request body as application/json.")
			return false
		}
	}
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(v); err != nil {
		var tooBig *http.MaxBytesError
		switch {
		case errors.As(err, &tooBig):
			writeProblem(w, r, http.StatusRequestEntityTooLarge, "request_too_large", "The request body is too large.")
		default:
			writeProblem(w, r, http.StatusBadRequest, "invalid_request", "The request body is not valid JSON for this endpoint.")
		}
		return false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		writeProblem(w, r, http.StatusBadRequest, "invalid_request", "The request body must be a single JSON value.")
		return false
	}
	return true
}

// decodeOptional is decode for endpoints whose body may be absent.
func (s *Server) decodeOptional(w http.ResponseWriter, r *http.Request, v any) bool {
	if r.ContentLength == 0 {
		return true
	}
	return s.decode(w, r, v)
}

// patch is a decoded JSON object that distinguishes "absent" from "null".
type patch map[string]json.RawMessage

// str returns nil when key is absent, a pointer to nil when it is null, and
// a pointer to the string otherwise.
func (p patch) str(key string) (**string, bool) {
	raw, ok := p[key]
	if !ok {
		return nil, true
	}
	var v *string
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, false
	}
	return &v, true
}

// get decodes key into dst if present, reporting false on a type mismatch.
func (p patch) get(key string, dst any) bool {
	raw, ok := p[key]
	if !ok || string(raw) == "null" {
		return true
	}
	return json.Unmarshal(raw, dst) == nil
}

func (p patch) raw(key string) json.RawMessage {
	if raw, ok := p[key]; ok && string(raw) != "null" {
		return raw
	}
	return nil
}

// bearer extracts the credential from an Authorization: Bearer header.
func bearer(r *http.Request) string {
	scheme, cred, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimSpace(cred)
}

// meta describes the request for sessions, rate limits and audit entries.
func (s *Server) meta(r *http.Request) service.RequestMeta {
	return service.RequestMeta{IP: s.clientIP(r), UserAgent: r.UserAgent(), RequestID: RequestIDFrom(r.Context())}
}

// clientIP returns the caller's address. X-Forwarded-For is honoured only
// when the direct peer is a configured trusted proxy; otherwise anyone
// could spoof their IP and dodge rate limits.
func (s *Server) clientIP(r *http.Request) netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	peer = peer.Unmap()
	if !s.trusted(peer) {
		return peer
	}
	// Walk right to left: the right-most untrusted hop is the client.
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for _, hop := range slices.Backward(hops) {
		addr, err := netip.ParseAddr(strings.TrimSpace(hop))
		if err != nil {
			break
		}
		if addr = addr.Unmap(); !s.trusted(addr) {
			return addr
		}
	}
	return peer
}

func (s *Server) trusted(addr netip.Addr) bool {
	for _, p := range s.trustedProxies {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// authContext authenticates a bearer token, when there is one, before the
// handler runs, and scopes the request to the caller's project (multi-project
// tenancy). Failures are recorded, not returned: only handlers that need a
// caller ask for it through s.user or s.admin, so a stray header on a public
// endpoint changes nothing.
//
// Admin paths accept API keys and operator tokens, and honour the
// Og-Auth-Project header; every other path accepts end-user access tokens.
func (s *Server) authContext(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := bearer(r)
		// Only the API authenticates callers; health checks, discovery and
		// the dashboard's static files never touch the database for a header.
		if token == "" || !strings.HasPrefix(r.URL.Path, "/v1/") {
			next.ServeHTTP(w, r)
			return
		}
		ctx := r.Context()
		var c caller
		switch {
		case isAdminPath(r.URL.Path):
			c.admin, c.err = s.deps.Service.AuthenticateAdmin(ctx, token)
			ref := r.Header.Get(service.ProjectHeader)
			if id, ok := issuerProject(r); ok && ref == "" {
				ref = id.String() // the issuer prefix names the project
			}
			if c.err == nil {
				ctx, c.err = s.deps.Service.ScopeAdmin(ctx, c.admin, ref)
			}
			if p, _ := service.ProjectFrom(ctx); c.err == nil && prefixMismatch(r, p) {
				c.admin, c.err = nil, service.ErrUnauthenticated
			}
		case secrettoken.IsAPIKey(token):
			c.err = service.ErrUnauthenticated // API keys only open the Admin API
		default:
			c.user, c.err = s.deps.Service.Authenticate(ctx, token)
			if c.err == nil && c.user.Session.Scopes != nil {
				// Issued to a third-party relying party: userinfo only.
				c.user, c.err = nil, service.ErrDelegatedToken
			}
			if c.err == nil && prefixMismatch(r, c.user.Session.ProjectID) {
				// Another project's token, sent to this project's issuer.
				c.user, c.err = nil, service.ErrUnauthenticated
			}
			if c.err == nil {
				ctx = service.WithProject(ctx, c.user.Session.ProjectID)
			}
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(ctx, callerKey{}, &c)))
	})
}

func isAdminPath(path string) bool {
	return strings.HasPrefix(path, "/v1/admin/") || path == "/v1/admin" || strings.HasPrefix(path, "/v1/revocations")
}

type callerKey struct{}

// caller is what authContext found.
type caller struct {
	user  *service.Principal
	admin *service.AdminPrincipal
	err   error
}

func callerOf(r *http.Request) *caller {
	c, _ := r.Context().Value(callerKey{}).(*caller)
	return c
}

// user returns the authenticated end user.
func (s *Server) user(w http.ResponseWriter, r *http.Request) (*service.Principal, bool) {
	c := callerOf(r)
	switch {
	case c == nil:
		s.fail(w, r, service.ErrUnauthenticated)
		return nil, false
	case c.err != nil:
		s.fail(w, r, c.err)
		return nil, false
	case c.user == nil:
		s.fail(w, r, service.ErrUnauthenticated)
		return nil, false
	}
	return c.user, true
}

// admin returns the authenticated Admin API caller after checking scope.
func (s *Server) admin(w http.ResponseWriter, r *http.Request, scope string) (*service.AdminPrincipal, bool) {
	c := callerOf(r)
	switch {
	case c == nil:
		s.fail(w, r, service.ErrUnauthenticated)
		return nil, false
	case c.err != nil:
		s.fail(w, r, c.err)
		return nil, false
	case c.admin == nil:
		s.fail(w, r, service.ErrUnauthenticated)
		return nil, false
	}
	if !c.admin.Can(scope) {
		s.fail(w, r, &service.Error{Status: http.StatusForbidden, Code: "insufficient_scope",
			Detail: "This API key lacks the " + scope + " scope."})
		return nil, false
	}
	return c.admin, true
}

// --- cookies and CSRF ------------------------------------------------------

// cookieName applies the __Host- prefix (SEC-7) when the server is on
// https. Browsers reject that prefix on plain http, so local development
// uses the bare name.
func (s *Server) cookieName(base string) string {
	if s.secureCookies {
		return "__Host-" + base
	}
	return base
}

func (s *Server) newCookie(base, value string, expires time.Time) *http.Cookie {
	c := &http.Cookie{ //nolint:gosec // Secure is off only when the server itself is on plain http (local development)
		Name: s.cookieName(base), Value: value, Path: "/",
		HttpOnly: true, Secure: s.secureCookies, SameSite: s.sameSite,
	}
	if value == "" {
		c.MaxAge = -1
	} else if !expires.IsZero() {
		c.Expires = expires
	}
	return c
}

func (s *Server) setRefreshCookie(w http.ResponseWriter, token string, expires time.Time) {
	http.SetCookie(w, s.newCookie("og_rt", token, expires))
}

func (s *Server) clearRefreshCookie(w http.ResponseWriter) {
	http.SetCookie(w, s.newCookie("og_rt", "", time.Time{}))
}

func (s *Server) cookie(r *http.Request, base string) string {
	c, err := r.Cookie(s.cookieName(base))
	if err != nil {
		return ""
	}
	return c.Value
}

// csrfOK implements SEC-8 for requests authenticated by the refresh cookie:
// the Origin (or Referer) must be an allowed origin, and the X-CSRF-Token
// header must match the CSRF cookie (double submit).
func (s *Server) csrfOK(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		if ref, err := url.Parse(r.Header.Get("Referer")); err == nil && ref.Host != "" {
			origin = ref.Scheme + "://" + ref.Host
		}
	}
	if origin == "" || !s.originAllowed(r.Context(), origin) {
		return false
	}
	header, cookie := r.Header.Get(headerCSRF), s.cookie(r, "og_csrf")
	return header != "" && subtle.ConstantTimeCompare([]byte(header), []byte(cookie)) == 1
}

var errCSRF = &service.Error{Status: http.StatusForbidden, Code: "csrf_failed",
	Detail: "The request could not be verified. Reload the page and try again."}

// --- CORS ------------------------------------------------------------------

type originCache struct {
	mu      sync.Mutex
	origins map[string]struct{}
	fetched time.Time
}

// projectOrigin reports whether origin is the custom domain the request
// arrived on (its hosted pages calling the API).
func (s *Server) projectOrigin(r *http.Request, origin string) bool {
	if _, ok := issuerProject(r); !ok {
		return false
	}
	return origin == s.deps.Service.IssuerOrigin(r.Context())
}

// originAllowed reports whether origin is this server's own origin or one
// an app has allow-listed. Matching is exact (SEC-9).
func (s *Server) originAllowed(ctx context.Context, origin string) bool {
	if origin == s.ownOrigin {
		return true
	}
	c := &s.origins
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.origins == nil || time.Since(c.fetched) > originsCacheTTL {
		list, err := s.deps.Service.AllowedOrigins(ctx)
		if err != nil {
			s.deps.Logger.WarnContext(ctx, "cors: loading allowed origins failed", slog.Any("err", err))
			if c.origins == nil {
				return false
			}
		} else {
			c.origins = make(map[string]struct{}, len(list))
			for _, o := range list {
				c.origins[o] = struct{}{}
			}
			c.fetched = time.Now()
		}
	}
	_, ok := c.origins[origin]
	return ok
}

// cors answers preflights and adds CORS headers for allowed origins only.
// Credentials are allowed because browser apps send the refresh cookie.
func (s *Server) cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin == "" {
			next.ServeHTTP(w, r)
			return
		}
		h := w.Header()
		h.Add("Vary", "Origin")
		switch {
		case publicCORS(r.URL.Path):
			// Keys, discovery and the OIDC protocol endpoints never use
			// cookies: any origin may call them, without credentials.
			h.Set("Access-Control-Allow-Origin", "*")
		case s.originAllowed(r.Context(), origin) || s.projectOrigin(r, origin):
			h.Set("Access-Control-Allow-Origin", origin)
			h.Set("Access-Control-Allow-Credentials", "true")
			h.Set("Access-Control-Expose-Headers", "X-Request-Id, Retry-After")
		default:
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			// No CORS headers: the browser will refuse to expose the response.
			next.ServeHTTP(w, r)
			return
		}
		if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
			// PUT: switching the active organization (PUT /v1/me/organization).
			h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
			h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-CSRF-Token, Idempotency-Key, Last-Event-ID")
			h.Set("Access-Control-Max-Age", "600")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// publicCORS lists paths any origin may call without credentials. The
// relying parties of the OIDC provider call the token, userinfo and revoke
// endpoints from their own origins; those requests authenticate with client
// credentials or bearer tokens, never cookies. /oauth2/authorize is a
// browser navigation, not a fetch.
func publicCORS(path string) bool {
	switch {
	case strings.HasSuffix(path, "/.well-known/jwks.json"), strings.HasSuffix(path, "/.well-known/openid-configuration"):
		return true
	case path == "/oauth2/token", path == "/oauth2/userinfo", path == "/oauth2/revoke", path == "/oauth2/introspect", path == "/oauth2/par":
		return true
	}
	return false
}
