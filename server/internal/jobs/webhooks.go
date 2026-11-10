package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"

	"github.com/og-auth/og-auth/server/internal/db/dbgen"
	"github.com/og-auth/og-auth/server/internal/metrics"
	"github.com/og-auth/og-auth/server/internal/webhook"
)

const (
	// deliveryWindow is how long a delivery keeps being retried before it is
	// declared dead (EVT-3).
	deliveryWindow  = 24 * time.Hour
	deliveryTimeout = 10 * time.Second
	maxBackoff      = 2 * time.Hour
)

// DispatchArgs fans one outbox event out to the matching endpoints.
type DispatchArgs struct {
	EventID uuid.UUID `json:"event_id"`
	// EndpointID, when set, targets a single endpoint (test events).
	EndpointID *uuid.UUID `json:"endpoint_id,omitempty"`
}

// Kind implements river.JobArgs.
func (DispatchArgs) Kind() string { return "webhook_dispatch" }

// DeliverArgs sends one event to one endpoint.
type DeliverArgs struct {
	DeliveryID uuid.UUID `json:"delivery_id"`
}

// Kind implements river.JobArgs.
func (DeliverArgs) Kind() string { return "webhook_deliver" }

// InsertOpts gives deliveries their own retry budget.
func (DeliverArgs) InsertOpts() river.InsertOpts { return river.InsertOpts{MaxAttempts: 30} }

// EndpointAAD binds an endpoint's sealed signing secret to its row.
func EndpointAAD(id uuid.UUID) []byte { return []byte("webhook_endpoints:" + id.String()) }

// EnqueueEvent schedules dispatch of an outbox event inside tx.
func (r *Runner) EnqueueEvent(ctx context.Context, tx pgx.Tx, eventID uuid.UUID) error {
	if _, err := r.client.InsertTx(ctx, tx, DispatchArgs{EventID: eventID}, nil); err != nil {
		return fmt.Errorf("jobs: enqueue event dispatch: %w", err)
	}
	return nil
}

// EnqueueTestEvent dispatches an event to one endpoint only.
func (r *Runner) EnqueueTestEvent(ctx context.Context, tx pgx.Tx, eventID, endpointID uuid.UUID) error {
	if _, err := r.client.InsertTx(ctx, tx, DispatchArgs{EventID: eventID, EndpointID: &endpointID}, nil); err != nil {
		return fmt.Errorf("jobs: enqueue test event: %w", err)
	}
	return nil
}

// EnqueueDelivery schedules (re)delivery of an existing delivery row.
func (r *Runner) EnqueueDelivery(ctx context.Context, tx pgx.Tx, deliveryID uuid.UUID) error {
	if _, err := r.client.InsertTx(ctx, tx, DeliverArgs{DeliveryID: deliveryID}, nil); err != nil {
		return fmt.Errorf("jobs: enqueue delivery: %w", err)
	}
	return nil
}

type dispatchWorker struct {
	river.WorkerDefaults[DispatchArgs]
	deps Deps
}

func (w *dispatchWorker) Work(ctx context.Context, job *river.Job[DispatchArgs]) error {
	tx, err := w.deps.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	q := dbgen.New(tx)
	event, err := q.GetOutboxEvent(ctx, job.Args.EventID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil // pruned
	} else if err != nil {
		return err
	}
	var endpoints []dbgen.WebhookEndpoint
	if job.Args.EndpointID != nil {
		ep, err := q.GetWebhookEndpoint(ctx, dbgen.GetWebhookEndpointParams{ID: *job.Args.EndpointID, ProjectID: event.ProjectID})
		if err != nil {
			return river.JobCancel(errors.New("jobs: test endpoint no longer exists"))
		}
		endpoints = []dbgen.WebhookEndpoint{ep}
	} else if endpoints, err = q.ListEndpointsForEvent(ctx, dbgen.ListEndpointsForEventParams{Type: event.Type, ProjectID: event.ProjectID}); err != nil {
		return err
	}
	now := time.Now()
	client := river.ClientFromContext[pgx.Tx](ctx)
	for _, ep := range endpoints {
		d, err := q.CreateWebhookDelivery(ctx, dbgen.CreateWebhookDeliveryParams{ID: uuid.Must(uuid.NewV7()), EndpointID: ep.ID, EventID: event.ID, Now: now})
		if err != nil {
			return err
		}
		if _, err := client.InsertTx(ctx, tx, DeliverArgs{DeliveryID: d.ID}, nil); err != nil {
			return err
		}
	}
	if err := q.MarkOutboxDispatched(ctx, dbgen.MarkOutboxDispatchedParams{ID: event.ID, Now: &now}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

type deliverWorker struct {
	river.WorkerDefaults[DeliverArgs]
	deps   Deps
	client *http.Client
}

// NextRetry backs off exponentially from 30 s up to 2 h between attempts.
func (w *deliverWorker) NextRetry(job *river.Job[DeliverArgs]) time.Time {
	backoff := 30 * time.Second << min(job.Attempt-1, 10)
	return time.Now().Add(min(backoff, maxBackoff))
}

// Timeout bounds one delivery attempt.
func (w *deliverWorker) Timeout(*river.Job[DeliverArgs]) time.Duration {
	return deliveryTimeout + 5*time.Second
}

type eventEnvelope struct {
	ID        uuid.UUID       `json:"id"`
	Type      string          `json:"type"`
	CreatedAt time.Time       `json:"created_at"`
	Data      json.RawMessage `json:"data"`
}

func (w *deliverWorker) Work(ctx context.Context, job *river.Job[DeliverArgs]) error {
	q := dbgen.New(w.deps.Pool)
	d, err := q.GetWebhookDelivery(ctx, job.Args.DeliveryID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	} else if err != nil {
		return err
	}
	now := time.Now()
	if now.Sub(d.CreatedAt) > deliveryWindow || job.Attempt >= job.MaxAttempts {
		_ = q.MarkDeliveryDead(ctx, dbgen.MarkDeliveryDeadParams{ID: d.ID, Now: now})
		return river.JobCancel(errors.New("jobs: webhook delivery gave up after 24 h"))
	}
	event, err := q.GetOutboxEvent(ctx, d.EventID)
	if err != nil {
		return river.JobCancel(errors.New("jobs: event no longer exists"))
	}
	// Endpoints only ever receive their own project's events.
	ep, err := q.GetWebhookEndpoint(ctx, dbgen.GetWebhookEndpointParams{ID: d.EndpointID, ProjectID: event.ProjectID})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil // endpoint deleted
	} else if err != nil {
		return err
	}
	secret, err := w.deps.Sealer.Open(ctx, ep.SecretEncrypted, EndpointAAD(ep.ID))
	if err != nil {
		return river.JobCancel(errors.New("jobs: webhook secret cannot be decrypted"))
	}
	defer clear(secret)
	body, err := json.Marshal(eventEnvelope{ID: event.ID, Type: event.Type, CreatedAt: event.OccurredAt, Data: event.Payload})
	if err != nil {
		return river.JobCancel(err)
	}

	status, sendErr := webhook.Deliver(ctx, w.client, ep.Url, event.ID.String(), secret, body, now)
	params := dbgen.RecordDeliveryAttemptParams{ID: d.ID, Now: now, Status: "failed"}
	if status != 0 {
		code := int32(status) //nolint:gosec // HTTP status codes are small
		params.StatusCode = &code
	}
	switch {
	case sendErr != nil:
		msg := sendErr.Error()
		params.Error = &msg
	case status >= 200 && status < 300:
		params.Status = "succeeded"
	default:
		msg := fmt.Sprintf("endpoint answered %d", status)
		params.Error = &msg
	}
	if err := q.RecordDeliveryAttempt(ctx, params); err != nil {
		return err
	}
	if params.Status == "succeeded" {
		metrics.WebhookDeliveries.WithLabelValues("succeeded").Inc()
		metrics.WebhookLag.Observe(now.Sub(event.OccurredAt).Seconds())
		return nil
	}
	metrics.WebhookDeliveries.WithLabelValues("failed").Inc()
	if errors.Is(sendErr, webhook.ErrBlockedAddress) {
		_ = q.MarkDeliveryDead(ctx, dbgen.MarkDeliveryDeadParams{ID: d.ID, Now: now})
		return river.JobCancel(sendErr) // retrying will not change the address
	}
	return errors.New(*params.Error) // retried with backoff
}
