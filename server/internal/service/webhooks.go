package service

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/url"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/og-auth/og-auth/server/internal/db/dbgen"
)

// WebhookQueue is what the admin API needs from the job queue.
type WebhookQueue interface {
	EnqueueTestEvent(ctx context.Context, tx pgx.Tx, eventID, endpointID uuid.UUID) error
	EnqueueDelivery(ctx context.Context, tx pgx.Tx, deliveryID uuid.UUID) error
}

// ScopeWebhooksRead and ScopeWebhooksWrite guard the webhook admin API.
const (
	ScopeWebhooksRead  = "webhooks:read"
	ScopeWebhooksWrite = "webhooks:write"
)

func endpointAAD(id uuid.UUID) []byte { return []byte("webhook_endpoints:" + id.String()) }

func newWebhookSecret() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("service: crypto/rand failed: " + err.Error())
	}
	return "whsec_" + base64.RawURLEncoding.EncodeToString(b)
}

// WebhookInput creates or updates an endpoint. Nil fields are unchanged.
type WebhookInput struct {
	URL         *string
	Description *string
	EventTypes  []string
	Enabled     *bool
}

func (s *Service) validateWebhook(in WebhookInput) *Error {
	if in.URL != nil {
		u, err := url.Parse(*in.URL)
		switch {
		case err != nil || u.Host == "" || u.User != nil || len(*in.URL) > 2048:
			return validationError(FieldError{Field: "url", Message: "Must be an absolute URL without credentials."})
		case u.Scheme != "https" && (u.Scheme != "http" || s.Config.IsProduction()):
			return validationError(FieldError{Field: "url", Message: "Must use https."})
		}
	}
	for _, t := range in.EventTypes {
		if !slices.Contains(AllEventTypes, t) {
			return validationError(FieldError{Field: "event_types", Message: fmt.Sprintf("Unknown event type %q.", truncate(t, 64))})
		}
	}
	if in.Description != nil && len(*in.Description) > 500 {
		return validationError(FieldError{Field: "description", Message: "At most 500 characters."})
	}
	return nil
}

// AdminCreateWebhook registers an endpoint and returns its signing secret,
// which is shown once.
func (s *Service) AdminCreateWebhook(ctx context.Context, meta RequestMeta, actor Actor, in WebhookInput) (dbgen.WebhookEndpoint, string, error) {
	if in.URL == nil {
		return dbgen.WebhookEndpoint{}, "", validationError(FieldError{Field: "url", Message: "URL is required."})
	}
	if verr := s.validateWebhook(in); verr != nil {
		return dbgen.WebhookEndpoint{}, "", verr
	}
	id := newID()
	secret := newWebhookSecret()
	sealed, err := s.Sealer.Seal(ctx, []byte(secret), endpointAAD(id))
	if err != nil {
		return dbgen.WebhookEndpoint{}, "", err
	}
	description := ""
	if in.Description != nil {
		description = *in.Description
	}
	ep, err := s.q.CreateWebhookEndpoint(ctx, dbgen.CreateWebhookEndpointParams{ProjectID: mustProject(ctx),
		ID: id, Url: *in.URL, Description: description, SecretEncrypted: sealed,
		EventTypes: emptyIfNil(in.EventTypes), Enabled: in.Enabled == nil || *in.Enabled, Now: s.now(),
	})
	if err != nil {
		return dbgen.WebhookEndpoint{}, "", fmt.Errorf("service: create webhook: %w", err)
	}
	s.audit(ctx, meta, auditEntry{Actor: actor, Action: "webhook.created", TargetType: "webhook", TargetID: id.String()})
	return ep, secret, nil
}

// AdminListWebhooks lists endpoints, without secrets.
func (s *Service) AdminListWebhooks(ctx context.Context) ([]dbgen.WebhookEndpoint, error) {
	eps, err := s.q.ListWebhookEndpoints(ctx, mustProject(ctx))
	if err != nil {
		return nil, fmt.Errorf("service: list webhooks: %w", err)
	}
	return eps, nil
}

// AdminGetWebhook loads an endpoint.
func (s *Service) AdminGetWebhook(ctx context.Context, id uuid.UUID) (dbgen.WebhookEndpoint, error) {
	ep, err := s.q.GetWebhookEndpoint(ctx, dbgen.GetWebhookEndpointParams{ID: id, ProjectID: mustProject(ctx)})
	if notFound(err) {
		return dbgen.WebhookEndpoint{}, ErrNotFound
	} else if err != nil {
		return dbgen.WebhookEndpoint{}, fmt.Errorf("service: load webhook: %w", err)
	}
	return ep, nil
}

// AdminUpdateWebhook changes an endpoint. rotateSecret issues a new
// signing secret, returned once.
func (s *Service) AdminUpdateWebhook(ctx context.Context, meta RequestMeta, actor Actor, id uuid.UUID, in WebhookInput, rotateSecret bool) (dbgen.WebhookEndpoint, string, error) {
	if verr := s.validateWebhook(in); verr != nil {
		return dbgen.WebhookEndpoint{}, "", verr
	}
	p := dbgen.UpdateWebhookEndpointParams{ProjectID: mustProject(ctx), ID: id, Url: in.URL, Description: in.Description, EventTypes: in.EventTypes, Enabled: in.Enabled, Now: s.now()}
	secret := ""
	if rotateSecret {
		secret = newWebhookSecret()
		sealed, err := s.Sealer.Seal(ctx, []byte(secret), endpointAAD(id))
		if err != nil {
			return dbgen.WebhookEndpoint{}, "", err
		}
		p.SecretEncrypted = sealed
	}
	ep, err := s.q.UpdateWebhookEndpoint(ctx, p)
	if notFound(err) {
		return dbgen.WebhookEndpoint{}, "", ErrNotFound
	} else if err != nil {
		return dbgen.WebhookEndpoint{}, "", fmt.Errorf("service: update webhook: %w", err)
	}
	s.audit(ctx, meta, auditEntry{Actor: actor, Action: "webhook.updated", TargetType: "webhook", TargetID: id.String(),
		Details: map[string]any{"secret_rotated": rotateSecret}})
	return ep, secret, nil
}

// AdminDeleteWebhook removes an endpoint and its delivery log.
func (s *Service) AdminDeleteWebhook(ctx context.Context, meta RequestMeta, actor Actor, id uuid.UUID) error {
	n, err := s.q.DeleteWebhookEndpoint(ctx, dbgen.DeleteWebhookEndpointParams{ID: id, ProjectID: mustProject(ctx)})
	if err != nil {
		return fmt.Errorf("service: delete webhook: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	s.audit(ctx, meta, auditEntry{Actor: actor, Action: "webhook.deleted", TargetType: "webhook", TargetID: id.String()})
	return nil
}

// AdminListDeliveries returns an endpoint's most recent deliveries (DASH-7).
func (s *Service) AdminListDeliveries(ctx context.Context, endpointID uuid.UUID, limit int) ([]dbgen.ListWebhookDeliveriesRow, error) {
	if _, err := s.AdminGetWebhook(ctx, endpointID); err != nil {
		return nil, err
	}
	rows, err := s.q.ListWebhookDeliveries(ctx, dbgen.ListWebhookDeliveriesParams{EndpointID: endpointID, Lim: pageSize(limit)})
	if err != nil {
		return nil, fmt.Errorf("service: list deliveries: %w", err)
	}
	return rows, nil
}

// AdminSendTestWebhook sends a webhook.test event to one endpoint.
func (s *Service) AdminSendTestWebhook(ctx context.Context, _ RequestMeta, _ Actor, endpointID uuid.UUID) error {
	if _, err := s.AdminGetWebhook(ctx, endpointID); err != nil {
		return err
	}
	return s.inTx(ctx, func(t *txScope) error {
		id := newID()
		if err := t.q.InsertOutboxEvent(ctx, dbgen.InsertOutboxEventParams{ProjectID: mustProject(ctx),
			ID: id, Type: EventWebhookTest, Payload: []byte(`{"message":"This is a test event from Og-Auth."}`), OccurredAt: s.now(),
		}); err != nil {
			return fmt.Errorf("service: store test event: %w", err)
		}
		return s.Webhooks.EnqueueTestEvent(ctx, t.tx, id, endpointID)
	})
}

// AdminReplayDelivery sends a past event to its endpoint again.
func (s *Service) AdminReplayDelivery(ctx context.Context, meta RequestMeta, actor Actor, deliveryID uuid.UUID) (dbgen.WebhookDelivery, error) {
	var replay dbgen.WebhookDelivery
	err := s.inTx(ctx, func(t *txScope) error {
		d, err := t.q.GetProjectWebhookDelivery(ctx, dbgen.GetProjectWebhookDeliveryParams{ID: deliveryID, ProjectID: mustProject(ctx)})
		if notFound(err) {
			return ErrNotFound
		} else if err != nil {
			return fmt.Errorf("service: load delivery: %w", err)
		}
		if replay, err = t.q.CreateWebhookDelivery(ctx, dbgen.CreateWebhookDeliveryParams{ID: newID(), EndpointID: d.EndpointID, EventID: d.EventID, Now: s.now()}); err != nil {
			return fmt.Errorf("service: create delivery: %w", err)
		}
		t.onCommit(func(ctx context.Context) {
			s.audit(ctx, meta, auditEntry{Actor: actor, Action: "webhook.replayed", TargetType: "webhook", TargetID: d.EndpointID.String(),
				Details: map[string]any{"delivery_id": deliveryID}})
		})
		return s.Webhooks.EnqueueDelivery(ctx, t.tx, replay.ID)
	})
	return replay, err
}
