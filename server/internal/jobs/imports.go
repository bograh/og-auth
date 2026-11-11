package jobs

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
)

// ImportArgs is a background user import (GAP-014).
type ImportArgs struct {
	ID uuid.UUID `json:"id"`
}

// Kind implements river.JobArgs.
func (ImportArgs) Kind() string { return "user_import" }

const importAttempts = 5

// InsertOpts implements river.JobArgsWithInsertOpts.
func (ImportArgs) InsertOpts() river.InsertOpts { return river.InsertOpts{MaxAttempts: importAttempts} }

// Importer runs imports; the service implements it.
type Importer interface {
	RunUserImport(ctx context.Context, id uuid.UUID) error
	FailUserImport(ctx context.Context, id uuid.UUID) error
}

// EnqueueImport queues an import inside tx.
func (r *Runner) EnqueueImport(ctx context.Context, tx pgx.Tx, id uuid.UUID) error {
	if _, err := r.client.InsertTx(ctx, tx, ImportArgs{ID: id}, nil); err != nil {
		return fmt.Errorf("jobs: enqueue import: %w", err)
	}
	return nil
}

type importWorker struct {
	river.WorkerDefaults[ImportArgs]
	deps Deps
}

// Timeout allows for large imports; progress is saved as it goes, so a
// retry carries on where the last attempt stopped.
func (w *importWorker) Timeout(*river.Job[ImportArgs]) time.Duration { return 30 * time.Minute }

func (w *importWorker) Work(ctx context.Context, job *river.Job[ImportArgs]) error {
	if w.deps.Importer == nil {
		return fmt.Errorf("jobs: no importer configured")
	}
	err := w.deps.Importer.RunUserImport(ctx, job.Args.ID)
	if err != nil && job.Attempt >= importAttempts {
		w.deps.Logger.ErrorContext(ctx, "user import failed", slog.String("import_id", job.Args.ID.String()), slog.Any("err", err))
		if ferr := w.deps.Importer.FailUserImport(context.WithoutCancel(ctx), job.Args.ID); ferr != nil {
			return ferr
		}
		return nil
	}
	return err
}

// LogoutArgs is the periodic back-channel logout run (OIDC Back-Channel
// Logout): relying parties hear about their ended sessions within seconds.
type LogoutArgs struct{}

// Kind implements river.JobArgs.
func (LogoutArgs) Kind() string { return "backchannel_logout" }

const logoutInterval = 3 * time.Second

// BackchannelLogouts sends logout tokens; the service implements it.
type BackchannelLogouts interface {
	RunBackchannelLogouts(ctx context.Context) (int, error)
}

type logoutWorker struct {
	river.WorkerDefaults[LogoutArgs]
	deps Deps
}

func (w *logoutWorker) Work(ctx context.Context, _ *river.Job[LogoutArgs]) error {
	if w.deps.Logouts == nil {
		return nil
	}
	_, err := w.deps.Logouts.RunBackchannelLogouts(ctx)
	return err
}
