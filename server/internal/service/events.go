package service

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/og-auth/og-auth/server/internal/db/dbgen"
)

// Webhook event types (EVT-1).
const (
	EventUserCreated      = "user.created"
	EventUserUpdated      = "user.updated"
	EventUserDeleted      = "user.deleted"
	EventUserLocked       = "user.locked"
	EventSessionCreated   = "session.created"
	EventSessionRevoked   = "session.revoked"
	EventMFAEnrolled      = "mfa.enrolled"
	EventMFARemoved       = "mfa.removed"
	EventPasswordChanged  = "password.changed"
	EventIdentityLinked   = "identity.linked"
	EventIdentityUnlinked = "identity.unlinked"
	EventOrgCreated       = "org.created"
	EventOrgDeleted       = "org.deleted"
	EventOrgMemberAdded   = "org.member.added"
	EventOrgMemberUpdated = "org.member.updated"
	EventOrgMemberRemoved = "org.member.removed"
	EventWebhookTest      = "webhook.test"
)

// AllEventTypes lists the event types an endpoint can subscribe to.
var AllEventTypes = []string{
	EventUserCreated, EventUserUpdated, EventUserDeleted, EventUserLocked,
	EventSessionCreated, EventSessionRevoked, EventMFAEnrolled, EventMFARemoved, EventPasswordChanged,
	EventIdentityLinked, EventIdentityUnlinked,
	EventOrgCreated, EventOrgDeleted, EventOrgMemberAdded, EventOrgMemberUpdated, EventOrgMemberRemoved,
}

// EventQueue schedules dispatch of an outbox event inside a transaction.
type EventQueue interface {
	EnqueueEvent(ctx context.Context, tx pgx.Tx, eventID uuid.UUID) error
}

// emit records an event in the outbox as part of the transaction (EVT-4).
// A failure is remembered and fails the whole transaction: the change and
// its event commit together or not at all.
func (t *txScope) emit(ctx context.Context, eventType string, data any) {
	if t.err != nil || t.events == nil {
		return
	}
	payload, err := json.Marshal(data)
	if err != nil {
		t.err = fmt.Errorf("service: encode %s event: %w", eventType, err)
		return
	}
	// The project decides whose webhooks see the event. Unscoped code is a
	// bug; refusing the change beats delivering it to the wrong tenant.
	project, err := projectOf(ctx)
	if err != nil {
		t.err = fmt.Errorf("service: %s event: %w", eventType, err)
		return
	}
	id := newID()
	if err := t.q.InsertOutboxEvent(ctx, dbgen.InsertOutboxEventParams{ProjectID: project,
		ID: id, Type: eventType, Payload: payload, OccurredAt: time.Now().UTC(),
	}); err != nil {
		t.err = fmt.Errorf("service: store %s event: %w", eventType, err)
		return
	}
	if err := t.events.EnqueueEvent(ctx, t.tx, id); err != nil {
		t.err = fmt.Errorf("service: queue %s event: %w", eventType, err)
	}
}

// emitNow records an event outside any other transaction.
func (s *Service) emitNow(ctx context.Context, eventType string, data any) error {
	return s.inTx(ctx, func(t *txScope) error {
		t.emit(ctx, eventType, data)
		return nil
	})
}

// UserEvent is the user object in event payloads. It carries no secrets
// and no private or server metadata.
type UserEvent struct {
	ID            uuid.UUID `json:"id"`
	Email         string    `json:"email"`
	EmailVerified bool      `json:"email_verified"`
	Status        string    `json:"status"`
	DisplayName   *string   `json:"display_name,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
}

func userPayload(u dbgen.User) map[string]any {
	return map[string]any{"user": UserEvent{
		ID: u.ID, Email: u.Email, EmailVerified: u.EmailVerifiedAt != nil, Status: u.Status,
		DisplayName: u.DisplayName, CreatedAt: u.CreatedAt,
	}}
}

func sessionPayload(sessionID, userID uuid.UUID, appID *uuid.UUID, reason string) map[string]any {
	m := map[string]any{"session_id": sessionID, "user_id": userID}
	if appID != nil {
		m["app_id"] = *appID
	}
	if reason != "" {
		m["reason"] = reason
	}
	return m
}
