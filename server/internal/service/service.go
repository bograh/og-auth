// Package service implements Og-Auth's behaviour: accounts, sessions,
// tokens, MFA, revocation and administration. The HTTP layer translates
// requests into calls on Service and Errors into problem responses.
package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/mail"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"github.com/og-auth/og-auth/server/internal/accesstoken"
	"github.com/og-auth/og-auth/server/internal/config"
	"github.com/og-auth/og-auth/server/internal/db/dbgen"
	"github.com/og-auth/og-auth/server/internal/envelope"
	"github.com/og-auth/og-auth/server/internal/geo"
	"github.com/og-auth/og-auth/server/internal/keys"
	ogmail "github.com/og-auth/og-auth/server/internal/mail"
	"github.com/og-auth/og-auth/server/internal/metrics"
	"github.com/og-auth/og-auth/server/internal/password"
	"github.com/og-auth/og-auth/server/internal/ratelimit"
	"github.com/og-auth/og-auth/server/internal/revocation"
	"github.com/og-auth/og-auth/server/internal/sms"
	"github.com/og-auth/og-auth/server/internal/stripe"
)

// DashboardAppID is the built-in app the admin dashboard signs in to.
var DashboardAppID = uuid.MustParse("00000000-0000-7000-8000-00000000da5b")

// Emailer queues transactional email inside a database transaction.
type Emailer interface {
	EnqueueEmail(ctx context.Context, tx pgx.Tx, to, kind string, data ogmail.Data) error
}

// Deps are the collaborators of Service.
type Deps struct {
	Config  *config.Config
	Logger  *slog.Logger
	Pool    *pgxpool.Pool
	Redis   *redis.Client
	Hasher  *password.Hasher
	Breach  password.BreachChecker
	Tokens  *accesstoken.Service
	Keys    *keys.Manager
	Sealer  *envelope.Sealer
	Limiter *ratelimit.Limiter
	Hub     *revocation.Hub
	Email   Emailer
	SMS     sms.Sender
	Events  EventQueue
	// Templates renders email; used for previews.
	Templates *ogmail.Templates
	// Webhooks schedules test events and replays.
	Webhooks WebhookQueue
	// Imports runs background user imports.
	Imports ImportQueue
	// OAuth overrides social provider endpoints by provider type (tests).
	OAuth map[string]OAuthEndpoints
	// Geo locates session IP addresses (SES-1); nil records no location.
	Geo *geo.Locator
	// Now is the clock; defaults to time.Now.
	Now func() time.Time
}

// Service is the application core.
type Service struct {
	Deps
	q    *dbgen.Queries
	bg   sync.WaitGroup
	oidc oidcCache

	projects projectCache
	hot      hotCaches

	hookOnce   sync.Once
	hookClient *http.Client

	// stripe sells plans in hosted mode; nil when billing is off.
	stripe *stripe.Client
}

// New returns a Service.
func New(deps Deps) *Service {
	if deps.Now == nil {
		deps.Now = time.Now
	}
	s := &Service{Deps: deps, q: dbgen.New(deps.Pool)}
	if deps.Config != nil && deps.Config.SaaS.BillingEnabled() {
		s.stripe = stripe.New(deps.Config.SaaS.Stripe.SecretKey.Reveal(), deps.Config.SaaS.Stripe.APIBase)
	}
	return s
}

// Wait blocks until background work started by requests has finished.
func (s *Service) Wait() { s.bg.Wait() }

// now returns the current time at microsecond precision, matching what
// PostgreSQL stores, so values compare equal after a round trip.
func (s *Service) now() time.Time { return s.Now().UTC().Truncate(time.Microsecond) }

// RequestMeta describes the HTTP request behind a call, for sessions,
// rate limits and the audit log.
type RequestMeta struct {
	IP        netip.Addr
	UserAgent string
	RequestID string
}

// geoJSON is the approximate location of the request's IP, for sessions.
func (s *Service) geoJSON(meta RequestMeta) []byte { return s.Geo.Lookup(meta.IP) }

func (m RequestMeta) ipPtr() *netip.Addr {
	if !m.IP.IsValid() {
		return nil
	}
	return &m.IP
}

func (m RequestMeta) uaPtr() *string {
	if m.UserAgent == "" {
		return nil
	}
	ua := m.UserAgent
	if len(ua) > 512 {
		ua = ua[:512]
	}
	return &ua
}

// FieldError is a validation problem with one input field.
type FieldError struct {
	Field   string
	Message string
}

// Error is a failure the caller is allowed to see. Anything else returned by
// Service is an internal error and must be reported as a generic 500.
type Error struct {
	Status     int
	Code       string
	Detail     string
	Fields     []FieldError
	RetryAfter time.Duration
}

func (e *Error) Error() string { return e.Code }

func newError(status int, code, detail string) *Error {
	return &Error{Status: status, Code: code, Detail: detail}
}

// Errors shared across flows. Authentication failures are deliberately
// indistinguishable from one another (SEC-5).
var (
	ErrInvalidCredentials = newError(http.StatusUnauthorized, "invalid_credentials", "Email or password is incorrect.")
	ErrUnauthenticated    = newError(http.StatusUnauthorized, "unauthenticated", "Sign in to continue.")
	ErrInvalidRefresh     = newError(http.StatusUnauthorized, "invalid_refresh_token", "The session has ended. Sign in again.")
	ErrInvalidToken       = newError(http.StatusBadRequest, "invalid_token", "This link is invalid or has expired. Request a new one.")
	ErrInvalidMFA         = newError(http.StatusUnauthorized, "invalid_mfa_code", "That code is incorrect or has expired.")
	ErrNotFound           = newError(http.StatusNotFound, "not_found", "")
	ErrForbidden          = newError(http.StatusForbidden, "forbidden", "You don't have permission to do this.")
	ErrReauthRequired     = newError(http.StatusForbidden, "reauthentication_required", "Sign in again to confirm this action.")
	ErrUnknownApp         = newError(http.StatusBadRequest, "unknown_app", "The app_id is not recognised.")
	ErrEmailNotVerified   = newError(http.StatusForbidden, "email_not_verified", "Verify your email address before signing in.")
	ErrAccountDisabled    = newError(http.StatusForbidden, "account_disabled", "This account has been disabled. Contact support.")
)

func validationError(fields ...FieldError) *Error {
	return &Error{Status: http.StatusUnprocessableEntity, Code: "validation_failed", Detail: "Some fields are invalid.", Fields: fields}
}

func rateLimited(retryAfter time.Duration) *Error {
	return &Error{Status: http.StatusTooManyRequests, Code: "rate_limited", Detail: "Too many attempts. Try again shortly.", RetryAfter: retryAfter}
}

// txScope is a transaction plus work to run only if it commits.
type txScope struct {
	tx     pgx.Tx
	q      *dbgen.Queries
	after  []func(ctx context.Context)
	events EventQueue
	// err is set by steps that cannot fail the caller directly (emit); it
	// rolls the transaction back.
	err error
	// project, when set by enter, scopes the post-commit callbacks.
	project uuid.UUID
	// finally runs once the transaction has ended, committed or not.
	finally []func(ctx context.Context)
}

// enter scopes the rest of a transaction, and its post-commit callbacks, to
// project. For flows that only learn their project inside the transaction,
// e.g. from a verification token.
func (t *txScope) enter(ctx context.Context, project uuid.UUID) context.Context {
	t.project = project
	return WithProject(ctx, project)
}

// onCommit registers fn to run after a successful commit. Use it for effects
// that must not happen for rolled-back changes: publishing revocations,
// writing audit entries.
func (t *txScope) onCommit(fn func(ctx context.Context)) { t.after = append(t.after, fn) }

// onFinish runs fn once the transaction has ended, whether it committed or
// rolled back: for records that must survive a rollback, such as the audit
// entry of a refused sign-in. Code inside a transaction must never use the
// pool (s.q, s.audit) directly: it already holds a connection, and under
// load every connection can end up waiting for a second one.
func (t *txScope) onFinish(fn func(ctx context.Context)) { t.finally = append(t.finally, fn) }

// inTx runs fn in a transaction. If fn returns an error the transaction is
// rolled back, unless the error is wrapped by commitAnyway.
func (s *Service) inTx(ctx context.Context, fn func(t *txScope) error) error {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("service: begin transaction: %w", err)
	}
	scope := &txScope{tx: tx, q: s.q.WithTx(tx), events: s.Events}
	defer func() {
		_ = tx.Rollback(context.WithoutCancel(ctx))
		// After the connection is back in the pool: these may use it.
		post := context.WithoutCancel(ctx)
		if scope.project != uuid.Nil {
			post = WithProject(post, scope.project)
		}
		for _, f := range scope.finally {
			f(post)
		}
	}()

	fnErr := fn(scope)
	if fnErr == nil && scope.err != nil {
		return scope.err
	}
	var keep *commitAnywayError
	if fnErr != nil && !errors.As(fnErr, &keep) {
		return fnErr
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("service: commit: %w", err)
	}
	post := context.WithoutCancel(ctx)
	if scope.project != uuid.Nil {
		post = WithProject(post, scope.project)
	}
	for _, f := range scope.after {
		f(post)
	}
	if keep != nil {
		return keep.err
	}
	return nil
}

// commitAnywayError marks an error that should be returned to the caller
// while still committing, e.g. "token reuse detected" after revoking.
type commitAnywayError struct{ err error }

func (c *commitAnywayError) Error() string { return c.err.Error() }
func (c *commitAnywayError) Unwrap() error { return c.err }

func commitAnyway(err error) error { return &commitAnywayError{err: err} }

// background runs fn after the request has been answered, so response
// timing does not depend on whether an account exists (SEC-5).
func (s *Service) background(ctx context.Context, name string, fn func(ctx context.Context) error) {
	bgCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	s.bg.Go(func() {
		defer cancel()
		if err := fn(bgCtx); err != nil {
			s.Logger.ErrorContext(bgCtx, "background task failed", slog.String("task", name), slog.Any("err", err))
		}
	})
}

// Actor is who performed an audited action.
type Actor struct {
	Type string // user, admin, api_key, system, anonymous
	ID   string
}

var (
	anonymous   = Actor{Type: "anonymous"}
	systemActor = Actor{Type: "system"}
)

func userActor(id uuid.UUID) Actor { return Actor{Type: "user", ID: id.String()} }

// Audit results.
const (
	resultSuccess = "success"
	resultFailure = "failure"
	resultDenied  = "denied"
)

type auditEntry struct {
	Actor      Actor
	Action     string
	TargetType string
	TargetID   string
	Result     string
	// Details must never contain secrets, tokens or passwords.
	Details map[string]any
}

// audit appends to the audit log (AUD-1). It is best-effort by design: a
// logging failure is reported but must not undo or block the action.
func (s *Service) audit(ctx context.Context, meta RequestMeta, e auditEntry) {
	id, err := uuid.NewV7()
	if err != nil {
		id = uuid.New()
	}
	details := []byte("{}")
	if len(e.Details) > 0 {
		if raw, err := json.Marshal(e.Details); err == nil {
			details = raw
		}
	}
	if e.Result == "" {
		e.Result = resultSuccess
	}
	// Unscoped entries are instance-level (signing keys, projects).
	var project *uuid.UUID
	if p, ok := ProjectFrom(ctx); ok {
		project = &p
	}
	err = s.q.InsertAuditEvent(context.WithoutCancel(ctx), dbgen.InsertAuditEventParams{
		ProjectID: project, ID: id, OccurredAt: s.now(), ActorType: e.Actor.Type, ActorID: strPtr(e.Actor.ID),
		Action: e.Action, TargetType: strPtr(e.TargetType), TargetID: strPtr(e.TargetID),
		Ip: meta.ipPtr(), UserAgent: meta.uaPtr(), RequestID: strPtr(meta.RequestID),
		Result: e.Result, Details: details,
	})
	if err != nil {
		s.Logger.ErrorContext(ctx, "audit log write failed", slog.String("action", e.Action), slog.Any("err", err))
	}
	if project != nil {
		s.recordAnalytics(context.WithoutCancel(ctx), *project, e, s.now())
	}
}

func strPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func newID() uuid.UUID {
	id, err := uuid.NewV7()
	if err != nil {
		return uuid.New()
	}
	return id
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func isForeignKeyViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23503"
}

func notFound(err error) bool { return errors.Is(err, pgx.ErrNoRows) }

// normalizeEmail validates and trims an address. Comparison is
// case-insensitive in the database (citext); the user's casing is kept.
func normalizeEmail(raw string) (string, bool) {
	email := strings.TrimSpace(raw)
	if email == "" || len(email) > 320 || strings.ContainsAny(email, " \t\r\n<>") {
		return "", false
	}
	addr, err := mail.ParseAddress(email)
	if err != nil || addr.Address != email || addr.Name != "" {
		return "", false
	}
	local, domain, ok := strings.Cut(email, "@")
	if !ok || local == "" || !strings.Contains(domain, ".") || strings.HasSuffix(domain, ".") {
		return "", false
	}
	return email, true
}

// limitKey hashes user-supplied values before they become Redis key parts.
func limitKey(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.Join(parts, "\x00"))))
	return hex.EncodeToString(sum[:12])
}

// allow applies a rate limit and converts a breach into a 429 Error.
func (s *Service) allow(ctx context.Context, scope, key string, limit int, window time.Duration) error {
	if ok, retry := s.Limiter.Allow(ctx, scope+":"+key, limit, window); !ok {
		metrics.RateLimited.WithLabelValues(scope).Inc()
		return rateLimited(retry)
	}
	return nil
}

// allowIP rate-limits by client IP. Requests with no usable IP share one bucket.
func (s *Service) allowIP(ctx context.Context, scope string, meta RequestMeta, limit int) error {
	return s.allow(ctx, scope+":ip", meta.IP.String(), limit, time.Minute)
}

// enterApp loads an app that end users can sign in to and scopes ctx to
// its project. Public flows start here: the app decides the project. When
// ctx is already scoped (an admin request, a signed-in user), an app from any
// other project is unknown.
func (s *Service) enterApp(ctx context.Context, id uuid.UUID) (context.Context, dbgen.App, error) {
	app, err := s.q.GetApp(ctx, id)
	// Machine clients have no users. Relying parties (oidc) only receive
	// users through the authorization flow, never a first-party sign-in,
	// whose session would open the whole user API.
	if notFound(err) || (err == nil && (app.Type == "m2m" || app.Type == appTypeOIDC)) {
		return ctx, dbgen.App{}, ErrUnknownApp
	}
	if err != nil {
		return ctx, dbgen.App{}, fmt.Errorf("service: load app: %w", err)
	}
	if cur, ok := ProjectFrom(ctx); ok && cur != app.ProjectID {
		return ctx, dbgen.App{}, ErrUnknownApp
	}
	if err := s.checkProjectActive(ctx, s.q, app.ProjectID); err != nil {
		return ctx, dbgen.App{}, err
	}
	return withApp(WithProject(ctx, app.ProjectID), app.ID), app, nil
}

// acctKey is the rate-limit key for an email address, per project.
func acctKey(ctx context.Context, email string) string {
	return limitKey(mustProject(ctx).String(), email)
}

// actionLink builds the URL emailed to the user. The SDK on the app's page
// reads og_action and og_token from the query string.
func actionLink(app dbgen.App, action, token string) ogmail.Data {
	data := ogmail.Data{AppName: app.Name}
	if app.AppUrl == nil || *app.AppUrl == "" {
		data.Token = token
		return data
	}
	sep := "?"
	if strings.Contains(*app.AppUrl, "?") {
		sep = "&"
	}
	data.Link = *app.AppUrl + sep + "og_action=" + action + "&og_token=" + token
	return data
}
