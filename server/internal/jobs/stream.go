package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/riverqueue/river"

	"github.com/og-auth/og-auth/server/internal/db/dbgen"
	"github.com/og-auth/og-auth/server/internal/siem"
	"github.com/og-auth/og-auth/server/internal/tenant"
)

const (
	streamBatch      = 500
	streamMaxBatches = 20 // per sink per run; the rest waits for the next run
)

// StreamArgs is the periodic SIEM export (AUD-4).
type StreamArgs struct{}

// Kind implements river.JobArgs.
func (StreamArgs) Kind() string { return "audit_stream" }

type streamWorker struct {
	river.WorkerDefaults[StreamArgs]
	deps   Deps
	client *http.Client
}

// SinkAAD binds a sink's sealed secret to the sink.
func SinkAAD(id uuid.UUID) []byte { return []byte("audit_sinks:" + id.String()) }

// streamEvent is one audit event as sinks receive it.
type streamEvent struct {
	ID         uuid.UUID       `json:"id"`
	OccurredAt time.Time       `json:"occurred_at"`
	ProjectID  *uuid.UUID      `json:"project_id"`
	ActorType  string          `json:"actor_type"`
	ActorID    *string         `json:"actor_id"`
	Action     string          `json:"action"`
	TargetType *string         `json:"target_type"`
	TargetID   *string         `json:"target_id"`
	IP         *string         `json:"ip"`
	UserAgent  *string         `json:"user_agent"`
	RequestID  *string         `json:"request_id"`
	Result     string          `json:"result"`
	Details    json.RawMessage `json:"details"`
}

// When implements siem.Timestamped.
func (e streamEvent) When() time.Time { return e.OccurredAt }

func (w *streamWorker) Work(ctx context.Context, _ *river.Job[StreamArgs]) error {
	tx, err := w.deps.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	q := dbgen.New(tx)
	// SKIP LOCKED: another worker already exporting a sink is left to it.
	sinks, err := q.LockDueAuditSinks(ctx)
	if err != nil {
		return err
	}
	for _, sink := range sinks {
		w.export(ctx, q, sink)
	}
	return tx.Commit(ctx)
}

// export sends a sink's pending events, batch by batch, moving its cursor
// after each delivered batch. A failure stops the sink until the next run.
func (w *streamWorker) export(ctx context.Context, q *dbgen.Queries, sink dbgen.AuditSink) {
	secret, err := w.deps.Sealer.Open(ctx, sink.SecretEncrypted, SinkAAD(sink.ID))
	if err != nil {
		w.fail(ctx, q, sink, errors.New("secret cannot be decrypted"))
		return
	}
	afterAt, afterID := sink.CursorOccurredAt, sink.CursorID
	for range streamMaxBatches {
		events, err := q.AuditEventsForSink(ctx, dbgen.AuditEventsForSinkParams{
			ProjectID: &sink.ProjectID, IncludeInstance: sink.ProjectID == tenant.Default,
			Before: time.Now().Add(-w.deps.StreamLag), AfterAt: afterAt, AfterID: afterID, Lim: streamBatch,
		})
		if err != nil || len(events) == 0 {
			return
		}
		lines := make([]any, len(events))
		for i, e := range events {
			se := streamEvent{ID: e.ID, OccurredAt: e.OccurredAt, ProjectID: e.ProjectID, ActorType: e.ActorType, ActorID: e.ActorID,
				Action: e.Action, TargetType: e.TargetType, TargetID: e.TargetID, UserAgent: e.UserAgent, RequestID: e.RequestID,
				Result: e.Result, Details: e.Details}
			if e.Ip != nil {
				ip := e.Ip.String()
				se.IP = &ip
			}
			lines[i] = se
		}
		body, err := siem.Lines(lines)
		if err != nil {
			w.fail(ctx, q, sink, err)
			return
		}
		batchID := uuid.Must(uuid.NewV7()).String()
		switch sink.Kind {
		case "http":
			var cfg siem.HTTPConfig
			_ = json.Unmarshal(sink.Config, &cfg)
			err = siem.SendHTTP(ctx, w.client, cfg, secret, batchID, body, time.Now())
		case "s3":
			var cfg siem.S3Config
			_ = json.Unmarshal(sink.Config, &cfg)
			err = siem.SendS3(ctx, w.client.Transport, cfg, string(secret), siem.ObjectKey(cfg.Prefix, events[0].OccurredAt, batchID), body)
		case "splunk":
			var cfg siem.SplunkConfig
			_ = json.Unmarshal(sink.Config, &cfg)
			err = siem.SendSplunk(ctx, w.client, cfg, string(secret), lines)
		case "datadog":
			var cfg siem.DatadogConfig
			_ = json.Unmarshal(sink.Config, &cfg)
			err = siem.SendDatadog(ctx, w.client, cfg, string(secret), lines)
		default:
			err = errors.New("unknown sink kind")
		}
		if err != nil {
			w.fail(ctx, q, sink, err)
			return
		}
		last := events[len(events)-1]
		at, id := last.OccurredAt, last.ID
		afterAt, afterID = &at, &id
		if err := q.AdvanceAuditSink(ctx, dbgen.AdvanceAuditSinkParams{ID: sink.ID, CursorOccurredAt: afterAt, CursorID: afterID, Now: ptr(time.Now())}); err != nil {
			return
		}
		if len(events) < streamBatch {
			return
		}
	}
}

func (w *streamWorker) fail(ctx context.Context, q *dbgen.Queries, sink dbgen.AuditSink, err error) {
	w.deps.Logger.WarnContext(ctx, "audit stream delivery failed", "sink_id", sink.ID, "err", err)
	msg := err.Error()
	_ = q.FailAuditSink(ctx, dbgen.FailAuditSinkParams{ID: sink.ID, LastError: &msg, Now: time.Now()})
}
