// Package app assembles the server from its configuration: database, Redis,
// encryption, signing keys, background jobs and the HTTP handler.
package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"github.com/og-auth/og-auth/server/internal/accesstoken"
	"github.com/og-auth/og-auth/server/internal/config"
	"github.com/og-auth/og-auth/server/internal/dashboardui"
	"github.com/og-auth/og-auth/server/internal/db"
	"github.com/og-auth/og-auth/server/internal/db/dbgen"
	"github.com/og-auth/og-auth/server/internal/envelope"
	"github.com/og-auth/og-auth/server/internal/geo"
	"github.com/og-auth/og-auth/server/internal/httpapi"
	"github.com/og-auth/og-auth/server/internal/jobs"
	"github.com/og-auth/og-auth/server/internal/keys"
	"github.com/og-auth/og-auth/server/internal/mail"
	"github.com/og-auth/og-auth/server/internal/metrics"
	"github.com/og-auth/og-auth/server/internal/password"
	"github.com/og-auth/og-auth/server/internal/ratelimit"
	"github.com/og-auth/og-auth/server/internal/revocation"
	"github.com/og-auth/og-auth/server/internal/service"
	"github.com/og-auth/og-auth/server/internal/sms"
	"github.com/og-auth/og-auth/server/internal/telemetry"
)

// startupTimeout bounds connecting to dependencies and running migrations.
const startupTimeout = 2 * time.Minute

// dataRetention is how long expired sessions and tokens are kept.
const dataRetention = 30 * 24 * time.Hour

// App holds the live dependencies of a running server.
type App struct {
	cfg     *config.Config
	logger  *slog.Logger
	pool    *pgxpool.Pool
	redis   *redis.Client
	keys    *keys.Manager
	hub     *revocation.Hub
	jobs    *jobs.Runner
	service *service.Service
	tracing *telemetry.Tracing
	geo     *geo.Locator
	// baseCtx carries New's values without its deadline, for shutdown work.
	baseCtx context.Context //nolint:containedctx // used only to flush traces on Close

	shutdown     chan struct{}
	shutdownOnce sync.Once
}

// Options adjusts how New prepares the application.
type Options struct {
	// SkipBootstrap leaves migrations and signing keys untouched; used by
	// CLI commands that manage those explicitly.
	SkipBootstrap bool
	// Sender overrides the email sender (tests).
	Sender mail.Sender
	// SMS replaces the configured SMS provider (tests).
	SMS sms.Sender
	// Breach overrides the breached-password checker (tests).
	Breach password.BreachChecker
	// Now overrides the clock (tests).
	Now func() time.Time
	// OAuth overrides social provider endpoints (tests).
	OAuth map[string]service.OAuthEndpoints
	// Work forces the job worker on or off; nil follows worker.enabled.
	Work *bool
	// Version is the build version, reported with traces.
	Version string
}

// New connects to PostgreSQL and Redis and, unless skipped, applies pending
// migrations (when database.migrate_on_boot is set) and ensures signing keys
// exist. Call Close when done.
func New(ctx context.Context, cfg *config.Config, logger *slog.Logger, opts Options) (*App, error) {
	ctx, cancel := context.WithTimeout(ctx, startupTimeout)
	defer cancel()

	masterKey, err := cfg.MasterKeyBytes()
	if err != nil {
		return nil, err
	}
	kp, err := envelope.NewLocalKeyProvider(masterKey)
	clear(masterKey)
	if err != nil {
		return nil, err
	}
	sealer := envelope.New(kp)

	tracing, err := telemetry.Setup(ctx, cfg.OTel, opts.Version)
	if err != nil {
		return nil, err
	}
	pool, err := db.Open(ctx, cfg.Database.URL.Reveal(), cfg.Database.MaxConns, tracing.Pool)
	if err != nil {
		_ = tracing.Shutdown(ctx)
		return nil, err
	}
	a := &App{cfg: cfg, logger: logger, pool: pool, tracing: tracing, shutdown: make(chan struct{}), baseCtx: context.WithoutCancel(ctx)}
	if tracing.Enabled() {
		logger.Info("tracing enabled", slog.String("endpoint", cfg.OTel.Endpoint), slog.Int("sample_percent", cfg.OTel.SamplePercent))
	}
	fail := func(err error) (*App, error) {
		a.Close()
		return nil, err
	}

	redisOpts, err := redis.ParseURL(cfg.Redis.URL.Reveal())
	if err != nil {
		// The parse error can echo the URL, which may contain a password.
		return fail(errors.New("app: invalid redis URL"))
	}
	a.redis = redis.NewClient(redisOpts)
	if err := tracing.Redis(a.redis); err != nil {
		return fail(fmt.Errorf("app: trace redis: %w", err))
	}
	if cfg.Geo.DatabasePath != "" {
		if a.geo, err = geo.Open(cfg.Geo.DatabasePath); err != nil {
			return fail(err)
		}
	}

	a.keys, err = keys.NewManager(pool, sealer, keys.Options{
		Alg: cfg.Tokens.SigningAlg, AccessTokenTTL: time.Hour, // the longest access-token lifetime an app may configure
		Now: opts.Now,
	})
	if err != nil {
		return fail(err)
	}

	if !opts.SkipBootstrap {
		if cfg.Database.MigrateOnBoot {
			applied, err := Migrate(ctx, pool)
			if err != nil {
				return fail(err)
			}
			logger.Info("database migrations applied", slog.Int("count", applied))
		}
		if err := a.keys.Bootstrap(ctx); err != nil {
			return fail(fmt.Errorf("app: bootstrap signing keys: %w", err))
		}
	}

	hasher, err := password.NewHasher(password.Params{ //nolint:contextcheck // one-off startup work
		MemoryKiB:   uint32(cfg.Security.Argon2.MemoryKiB),  //nolint:gosec // range-checked by config validation
		Iterations:  uint32(cfg.Security.Argon2.Iterations), //nolint:gosec // range-checked by config validation
		Parallelism: uint8(cfg.Security.Argon2.Parallelism), //nolint:gosec // range-checked by config validation
	})
	if err != nil {
		return fail(err)
	}
	breach := opts.Breach
	if breach == nil {
		breach = password.NoBreachCheck{}
		if cfg.Security.BreachCheck == "hibp" {
			breach = password.HIBP{}
		}
	}
	sender := opts.Sender
	if sender == nil {
		switch cfg.Email.EmailProvider() {
		case "":
			sender = mail.Discard{}
		case config.EmailSMTP:
			sender = mail.NewSMTP(cfg.Email)
		default:
			sender = mail.NewAPI(cfg.Email, "")
		}
	}

	work := cfg.Worker.Enabled
	if opts.Work != nil {
		work = *opts.Work
	}
	if opts.SkipBootstrap {
		work = false
	}
	templates := mail.NewTemplates(cfg.Email.TemplatesDir).WithStore(service.NewTemplateStore(dbgen.New(pool)))
	importer := &lazyImporter{}
	a.jobs, err = jobs.New(jobs.Deps{
		Importer: importer, Logouts: importer,
		Pool: pool, Logger: logger, Sealer: sealer, Sender: sender, Templates: templates,
		Keys: a.keys, KeyInterval: cfg.Tokens.KeyRotationInterval, Retention: dataRetention, JobMiddleware: tracing.JobMiddleware(), IPRetention: cfg.Geo.IPRetention,
		AuditRetention: cfg.Audit.Retention, AllowPrivateWebhooks: cfg.Security.WebhookAllowPrivate,
		StreamInterval: cfg.Audit.StreamInterval, StreamLag: cfg.Audit.StreamLag,
	}, work)
	if err != nil {
		return fail(err)
	}

	smsSender := opts.SMS
	if smsSender == nil {
		smsSender = sms.Discard{}
		switch cfg.SMS.Provider {
		case "vonage":
			smsSender = sms.Vonage{APIKey: cfg.SMS.Vonage.APIKey, APISecret: cfg.SMS.Vonage.APISecret.Reveal(), From: cfg.SMS.From, BaseURL: cfg.SMS.Vonage.BaseURL}
		case "messagebird":
			smsSender = sms.MessageBird{AccessKey: cfg.SMS.MessageBird.AccessKey.Reveal(), From: cfg.SMS.From, BaseURL: cfg.SMS.MessageBird.BaseURL}
		case "twilio":
			smsSender = sms.Twilio{AccountSID: cfg.SMS.Twilio.AccountSID, AuthToken: cfg.SMS.Twilio.AuthToken.Reveal(),
				From: cfg.SMS.From, BaseURL: cfg.SMS.Twilio.BaseURL}
		}
	}
	tokens := accesstoken.New(a.keys, cfg.Issuer(), opts.Now)
	deps := service.Deps{
		Config: cfg, Logger: logger, Pool: pool, Redis: a.redis, Hasher: hasher, Breach: breach,
		Tokens: tokens, Keys: a.keys, Sealer: sealer,
		Limiter: ratelimit.New(a.redis, logger), SMS: smsSender, Email: a.jobs, Events: a.jobs, Webhooks: a.jobs, Imports: a.jobs, Templates: templates, Now: opts.Now, OAuth: opts.OAuth, Geo: a.geo,
	}
	// The hub reads revocations from the service, and the service publishes
	// to the hub.
	source := &lazySource{}
	a.hub = revocation.NewHub(a.redis, source, logger)
	deps.Hub = a.hub
	a.service = service.New(deps)
	tokens.SetIssuers(a.service) // per-project issuers (GAP-022)
	source.svc = a.service
	importer.svc = a.service

	if !opts.SkipBootstrap {
		if err := a.service.EnsureDashboardApp(ctx); err != nil {
			return fail(err)
		}
	}
	// Settings are read inside transactions; load them before serving.
	// (Not for commands that run before migrations, such as migrate.)
	if !opts.SkipBootstrap {
		if err := a.service.WarmProjects(ctx); err != nil {
			return fail(err)
		}
	}
	return a, nil
}

type lazySource struct{ svc *service.Service }

// lazyImporter lets the job runner, built before the service, call it.
type lazyImporter struct{ svc *service.Service }

func (l *lazyImporter) RunUserImport(ctx context.Context, id uuid.UUID) error {
	return l.svc.RunUserImport(ctx, id)
}

func (l *lazyImporter) RunBackchannelLogouts(ctx context.Context) (int, error) {
	return l.svc.RunBackchannelLogouts(ctx)
}

func (l *lazyImporter) FailUserImport(ctx context.Context, id uuid.UUID) error {
	return l.svc.FailUserImport(ctx, id)
}

func (l *lazySource) RevocationsSince(ctx context.Context, since time.Time) ([]revocation.Event, error) {
	return l.svc.RevocationsSince(ctx, since)
}

// Migrate applies Og-Auth's schema migrations and the job queue's own.
func Migrate(ctx context.Context, pool *pgxpool.Pool) (int, error) {
	applied, err := db.Migrate(ctx, pool)
	if err != nil {
		return applied, err
	}
	return applied, jobs.Migrate(ctx, pool)
}

// Pool exposes the database pool to CLI commands.
func (a *App) Pool() *pgxpool.Pool { return a.pool }

// Keys exposes the signing key manager to CLI commands.
func (a *App) Keys() *keys.Manager { return a.keys }

// Service exposes the application core to CLI commands and tests.
func (a *App) Service() *service.Service { return a.service }

// Handler returns the HTTP handler.
func (a *App) Handler() http.Handler {
	proxies, _ := a.cfg.TrustedProxyPrefixes() // validated at startup
	var landing http.Handler
	if a.cfg.Server.LandingPage || a.cfg.SaaS.Enabled {
		landing = dashboardui.LandingHandler()
	}
	return a.tracing.Handler(httpapi.NewHandler(httpapi.Deps{
		Logger:   a.logger,
		Postgres: httpapi.PingerFunc(a.pool.Ping),
		Redis:    httpapi.PingerFunc(func(ctx context.Context) error { return a.redis.Ping(ctx).Err() }),
		Keys:     a.keys, Service: a.service, Hub: a.hub,
		HSTS: a.cfg.IsProduction(), PublicURL: a.cfg.Issuer(), CookieSameSite: a.cfg.Security.CookieSameSite,
		TrustedProxies: proxies, Shutdown: a.shutdown, Dashboard: dashboardui.Handler("/dashboard"), Hosted: dashboardui.HostedHandler("/hosted"),
		Landing: landing,
	}))
}

// StartBackground starts the revocation bridge and the job worker. They
// stop when ctx is cancelled or StopBackground is called.
func (a *App) StartBackground(ctx context.Context) error {
	go a.hub.Run(ctx)
	if err := a.jobs.Start(ctx); err != nil {
		return fmt.Errorf("app: start job worker: %w", err)
	}
	return nil
}

// StopBackground ends long-lived streams, waits for request-spawned
// background work and stops the job worker.
func (a *App) StopBackground(ctx context.Context) {
	a.shutdownOnce.Do(func() { close(a.shutdown) })
	a.service.Wait()
	if err := a.jobs.Stop(ctx); err != nil {
		a.logger.Warn("job worker did not stop cleanly", slog.Any("err", err))
	}
}

// Serve listens on the configured address until ctx is cancelled, then
// drains in-flight requests for up to server.shutdown_timeout.
func (a *App) Serve(ctx context.Context) error {
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", a.cfg.Server.Addr)
	if err != nil {
		return fmt.Errorf("app: listen on %s: %w", a.cfg.Server.Addr, err)
	}
	return a.ServeListener(ctx, ln)
}

// ServeListener is Serve on an existing listener.
func (a *App) ServeListener(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler:           a.Handler(),
		ReadTimeout:       a.cfg.Server.ReadTimeout,
		ReadHeaderTimeout: min(a.cfg.Server.ReadTimeout, 10*time.Second),
		WriteTimeout:      a.cfg.Server.WriteTimeout,
		IdleTimeout:       a.cfg.Server.IdleTimeout,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(a.logger.Handler(), slog.LevelWarn),
	}
	bgCtx, stopBg := context.WithCancel(context.WithoutCancel(ctx))
	defer stopBg()
	if err := a.StartBackground(bgCtx); err != nil {
		_ = ln.Close()
		return err
	}
	if a.cfg.Server.MetricsAddr != "" {
		go func() {
			if err := metrics.Serve(bgCtx, a.cfg.Server.MetricsAddr); err != nil {
				a.logger.Error("metrics listener failed", slog.Any("err", err))
			}
		}()
	}

	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ln) }()
	a.logger.Info("server listening", slog.String("addr", ln.Addr().String()), slog.String("issuer", a.cfg.Issuer()), slog.String("env", a.cfg.Env))

	select {
	case err := <-errCh:
		return fmt.Errorf("app: serve: %w", err)
	case <-ctx.Done():
	}

	a.logger.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), a.cfg.Server.ShutdownTimeout)
	defer cancel()
	a.shutdownOnce.Do(func() { close(a.shutdown) }) // end SSE streams so Shutdown can finish
	err := srv.Shutdown(shutdownCtx)
	a.StopBackground(shutdownCtx)
	if err != nil {
		return fmt.Errorf("app: graceful shutdown: %w", err)
	}
	return nil
}

// RunWorker runs only the background job worker until ctx is cancelled
// (`og-auth worker`).
func (a *App) RunWorker(ctx context.Context) error {
	bgCtx, stopBg := context.WithCancel(context.WithoutCancel(ctx))
	defer stopBg()
	if err := a.jobs.Start(bgCtx); err != nil {
		return fmt.Errorf("app: start job worker: %w", err)
	}
	a.logger.Info("worker running")
	<-ctx.Done()
	stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), a.cfg.Server.ShutdownTimeout)
	defer cancel()
	return a.jobs.Stop(stopCtx)
}

// Close releases database and Redis connections.
func (a *App) Close() {
	if err := a.tracing.Shutdown(a.baseCtx); err != nil {
		a.logger.Warn("trace export did not flush", slog.Any("err", err))
	}
	if a.redis != nil {
		_ = a.redis.Close()
	}
	if a.pool != nil {
		a.pool.Close()
	}
	_ = a.geo.Close()
}
