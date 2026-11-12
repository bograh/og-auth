// Package jobs runs background work on the PostgreSQL-backed River queue:
// email delivery and periodic maintenance. Jobs are enqueued in the same
// transaction as the data change that caused them, so a crash never loses
// an email or sends one for a change that rolled back.
package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivermigrate"
	"github.com/riverqueue/river/rivertype"

	"github.com/og-auth/og-auth/server/internal/db/dbgen"
	"github.com/og-auth/og-auth/server/internal/envelope"
	"github.com/og-auth/og-auth/server/internal/mail"
	"github.com/og-auth/og-auth/server/internal/tenant"
	"github.com/og-auth/og-auth/server/internal/webhook"
)

// emailAAD binds sealed email payloads to their purpose.
var emailAAD = []byte("jobs:email")

// EmailArgs is a queued email. The template data contains single-use links,
// so it is envelope-encrypted: tokens must not sit readable in the job table.
type EmailArgs struct {
	To       string `json:"to"`
	Template string `json:"template"`
	Sealed   []byte `json:"sealed"`
	// Project picks the project's template overrides. Zero for jobs queued
	// before multi-project tenancy (the default project's).
	Project uuid.UUID `json:"project,omitzero"`
}

// Kind implements river.JobArgs.
func (EmailArgs) Kind() string { return "email" }

// MaintenanceArgs is the periodic housekeeping job.
type MaintenanceArgs struct{}

// Kind implements river.JobArgs.
func (MaintenanceArgs) Kind() string { return "maintenance" }

// KeyRotator rotates signing keys on schedule.
type KeyRotator interface {
	RotateIfDue(ctx context.Context, interval time.Duration) (bool, error)
}

// Deps are the collaborators jobs need.
type Deps struct {
	// IPRetention, if set, clears session IPs and locations unused this long.
	IPRetention time.Duration
	// JobMiddleware, if set, wraps every job (tracing).
	JobMiddleware rivertype.Middleware
	Pool          *pgxpool.Pool
	Logger        *slog.Logger
	Sealer        *envelope.Sealer
	Sender        mail.Sender
	Templates     *mail.Templates
	Keys          KeyRotator
	KeyInterval   time.Duration
	// Retention is how long expired sessions and tokens are kept before
	// being deleted.
	Retention time.Duration
	// AuditRetention is how long audit events are kept (AUD-3). Zero keeps
	// them forever.
	AuditRetention time.Duration
	// AllowPrivateWebhooks lets webhooks reach private and loopback
	// addresses. Development only.
	AllowPrivateWebhooks bool
	// StreamInterval and StreamLag pace the SIEM export (AUD-4).
	StreamInterval, StreamLag time.Duration
	// Importer runs background user imports.
	Importer Importer
	// Logouts announces ended sessions to relying parties.
	Logouts BackchannelLogouts
}

// Runner owns the River client.
type Runner struct {
	client *river.Client[pgx.Tx]
	deps   Deps
	works  bool
}

// Migrate creates or updates River's own tables.
func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	m, err := rivermigrate.New(riverpgxv5.New(pool), nil)
	if err != nil {
		return fmt.Errorf("jobs: migrator: %w", err)
	}
	if _, err := m.Migrate(ctx, rivermigrate.DirectionUp, nil); err != nil {
		return fmt.Errorf("jobs: migrate queue tables: %w", err)
	}
	return nil
}

// New builds a Runner. With work=false it can only enqueue; another process
// (og-auth worker) executes the jobs.
func New(deps Deps, work bool) (*Runner, error) {
	workers := river.NewWorkers()
	river.AddWorker(workers, &emailWorker{deps: deps})
	river.AddWorker(workers, &maintenanceWorker{deps: deps})
	river.AddWorker(workers, &dispatchWorker{deps: deps})
	river.AddWorker(workers, &deliverWorker{deps: deps, client: webhook.NewClient(deps.AllowPrivateWebhooks, deliveryTimeout)})
	river.AddWorker(workers, &importWorker{deps: deps})
	river.AddWorker(workers, &logoutWorker{deps: deps})
	river.AddWorker(workers, &streamWorker{deps: deps, client: webhook.NewClient(deps.AllowPrivateWebhooks, deliveryTimeout)})

	cfg := &river.Config{Workers: workers, Logger: deps.Logger, JobTimeout: time.Minute}
	if deps.JobMiddleware != nil {
		cfg.Middleware = []rivertype.Middleware{deps.JobMiddleware}
	}
	if work {
		cfg.Queues = map[string]river.QueueConfig{river.QueueDefault: {MaxWorkers: 20}}
		cfg.PeriodicJobs = []*river.PeriodicJob{
			river.NewPeriodicJob(river.PeriodicInterval(time.Hour),
				func() (river.JobArgs, *river.InsertOpts) { return MaintenanceArgs{}, nil },
				&river.PeriodicJobOpts{RunOnStart: true}),
			river.NewPeriodicJob(river.PeriodicInterval(max(deps.StreamInterval, time.Second)),
				func() (river.JobArgs, *river.InsertOpts) { return StreamArgs{}, nil }, nil),
			river.NewPeriodicJob(river.PeriodicInterval(logoutInterval),
				func() (river.JobArgs, *river.InsertOpts) { return LogoutArgs{}, nil }, nil),
		}
	}
	client, err := river.NewClient(riverpgxv5.New(deps.Pool), cfg)
	if err != nil {
		return nil, fmt.Errorf("jobs: client: %w", err)
	}
	return &Runner{client: client, deps: deps, works: work}, nil
}

// Start begins executing jobs. A no-op for enqueue-only runners.
func (r *Runner) Start(ctx context.Context) error {
	if !r.works {
		return nil
	}
	return r.client.Start(ctx)
}

// Stop finishes in-flight jobs and stops.
func (r *Runner) Stop(ctx context.Context) error {
	if !r.works {
		return nil
	}
	return r.client.Stop(ctx)
}

// EnqueueEmail queues an email inside tx; it is sent only if tx commits.
func (r *Runner) EnqueueEmail(ctx context.Context, tx pgx.Tx, to, kind string, data mail.Data) error {
	raw, err := json.Marshal(data)
	if err != nil {
		return fmt.Errorf("jobs: encode email: %w", err)
	}
	sealed, err := r.deps.Sealer.Seal(ctx, raw, emailAAD)
	if err != nil {
		return err
	}
	project, _ := tenant.From(ctx)
	if _, err := r.client.InsertTx(ctx, tx, EmailArgs{To: to, Template: kind, Sealed: sealed, Project: project}, nil); err != nil {
		return fmt.Errorf("jobs: enqueue email: %w", err)
	}
	return nil
}

type emailWorker struct {
	river.WorkerDefaults[EmailArgs]
	deps Deps
}

func (w *emailWorker) Work(ctx context.Context, job *river.Job[EmailArgs]) error {
	raw, err := w.deps.Sealer.Open(ctx, job.Args.Sealed, emailAAD)
	if err != nil {
		// Undecryptable (master key changed): retrying cannot help.
		return river.JobCancel(errors.New("jobs: email payload cannot be decrypted"))
	}
	var data mail.Data
	if err := json.Unmarshal(raw, &data); err != nil {
		return river.JobCancel(errors.New("jobs: email payload is malformed"))
	}
	project := job.Args.Project
	if project == uuid.Nil {
		project = tenant.Default
	}
	msg, err := w.deps.Templates.Render(tenant.With(ctx, project), job.Args.Template, job.Args.To, data)
	if err != nil {
		return river.JobCancel(err)
	}
	msg.From = projectSender(ctx, dbgen.New(w.deps.Pool), project)
	if err := w.deps.Sender.Send(ctx, msg); err != nil {
		if errors.Is(err, mail.ErrNotConfigured) {
			w.deps.Logger.WarnContext(ctx, "email not sent: no email provider configured", slog.String("kind", job.Args.Template))
			return river.JobCancel(err)
		}
		return err // retried with backoff
	}
	return nil
}

type maintenanceWorker struct {
	river.WorkerDefaults[MaintenanceArgs]
	deps Deps
}

func (w *maintenanceWorker) Work(ctx context.Context, _ *river.Job[MaintenanceArgs]) error {
	q := dbgen.New(w.deps.Pool)
	now := time.Now()
	var errs []error

	// Keep audit partitions ready for the next few months.
	month := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	for i := range 4 {
		if err := q.EnsureAuditPartition(ctx, pgtype.Date{Time: month.AddDate(0, i, 0), Valid: true}); err != nil {
			errs = append(errs, fmt.Errorf("ensure audit partition: %w", err))
		}
	}

	before := now.Add(-w.deps.Retention)
	sessions, err := q.DeleteExpiredSessions(ctx, before)
	if err != nil {
		errs = append(errs, fmt.Errorf("delete expired sessions: %w", err))
	}
	if w.deps.IPRetention > 0 {
		if _, err := q.ForgetSessionIPs(ctx, now.Add(-w.deps.IPRetention)); err != nil {
			errs = append(errs, fmt.Errorf("forget session IPs: %w", err))
		}
	}
	tokens, err := q.DeleteExpiredVerificationTokens(ctx, before)
	if err != nil {
		errs = append(errs, fmt.Errorf("delete expired verification tokens: %w", err))
	}

	// Safety net for events whose dispatch job was lost.
	if ids, err := q.ListUndispatchedEvents(ctx, now.Add(-10*time.Minute)); err != nil {
		errs = append(errs, fmt.Errorf("list undispatched events: %w", err))
	} else {
		client := river.ClientFromContext[pgx.Tx](ctx)
		for _, id := range ids {
			if _, err := client.Insert(ctx, DispatchArgs{EventID: id}, nil); err != nil {
				errs = append(errs, fmt.Errorf("requeue event: %w", err))
			}
		}
	}
	if _, err := q.DeleteOldOutboxEvents(ctx, now.Add(-w.deps.Retention)); err != nil {
		errs = append(errs, fmt.Errorf("delete old events: %w", err))
	}
	if w.deps.AuditRetention > 0 {
		if err := dropAuditPartitions(ctx, w.deps.Pool, now.Add(-w.deps.AuditRetention)); err != nil {
			errs = append(errs, fmt.Errorf("audit retention: %w", err))
		}
	}

	// Analytics are kept for 400 days (service.AnalyticsRetention).
	if err := q.DeleteOldAnalytics(ctx, pgtype.Date{Time: now.AddDate(0, 0, -400), Valid: true}); err != nil {
		errs = append(errs, fmt.Errorf("delete old analytics: %w", err))
	}

	// Stripe redelivers events for up to three days; a month of handled
	// event IDs is plenty to recognise redeliveries.
	if _, err := q.DeleteOldStripeEvents(ctx, now.AddDate(0, 0, -30)); err != nil {
		errs = append(errs, fmt.Errorf("delete old stripe events: %w", err))
	}

	// Finish hard deletes once the erased users' access tokens have expired.
	if _, err := q.DeleteErasedUsers(ctx, ptr(now.Add(-2*time.Hour))); err != nil {
		errs = append(errs, fmt.Errorf("delete erased users: %w", err))
	}

	if w.deps.Keys != nil && w.deps.KeyInterval > 0 {
		rotated, err := w.deps.Keys.RotateIfDue(ctx, w.deps.KeyInterval)
		if err != nil {
			errs = append(errs, fmt.Errorf("scheduled key rotation: %w", err))
		} else if rotated {
			w.deps.Logger.InfoContext(ctx, "signing key rotated on schedule")
		}
	}
	w.deps.Logger.DebugContext(ctx, "maintenance finished",
		slog.Int64("sessions_deleted", sessions), slog.Int64("tokens_deleted", tokens))
	return errors.Join(errs...)
}

func ptr[T any](v T) *T { return &v }

// projectSender is the project's own sender address (GAP-021), or "" for
// the deployment's.
func projectSender(ctx context.Context, q *dbgen.Queries, project uuid.UUID) string {
	p, err := q.GetProject(ctx, project)
	if err != nil {
		return ""
	}
	var st struct {
		EmailFrom string `json:"email_from"`
	}
	_ = json.Unmarshal(p.Settings, &st)
	return st.EmailFrom
}
