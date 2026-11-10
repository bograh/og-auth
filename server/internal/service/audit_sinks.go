package service

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/google/uuid"

	"github.com/og-auth/og-auth/server/internal/db/dbgen"
	"github.com/og-auth/og-auth/server/internal/jobs"
	"github.com/og-auth/og-auth/server/internal/secrettoken"
	"github.com/og-auth/og-auth/server/internal/siem"
)

// Audit log streaming to a SIEM (AUD-4). The export itself runs in the jobs
// package; this is the admin side.

// AuditSinkInput creates a sink.
type AuditSinkInput struct {
	Name string
	Kind string // http or s3
	HTTP siem.HTTPConfig
	S3   siem.S3Config
	// SecretAccessKey is the S3 secret; HTTP sinks get a signing secret.
	SecretAccessKey string
	// FromBeginning also sends events already in the log; otherwise the
	// sink starts with events from now on.
	FromBeginning bool
}

func (s *Service) checkSinkURL(field, raw string) *Error {
	u, err := url.Parse(raw)
	bad := validationError(FieldError{Field: field, Message: "Enter an https URL."})
	if err != nil || u.Host == "" || u.User != nil || len(raw) > 2048 {
		return bad
	}
	if u.Scheme != "https" && (u.Scheme != "http" || s.Config.IsProduction()) {
		return bad
	}
	return nil
}

// AdminCreateAuditSink adds a sink to the current project. For HTTP sinks it
// returns the signing secret, once.
func (s *Service) AdminCreateAuditSink(ctx context.Context, meta RequestMeta, actor Actor, in AuditSinkInput) (dbgen.AuditSink, string, error) {
	project, err := projectOf(ctx)
	if err != nil {
		return dbgen.AuditSink{}, "", err
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 100 {
		return dbgen.AuditSink{}, "", validationError(FieldError{Field: "name", Message: "Name must be 1–100 characters."})
	}
	var config []byte
	var secret, shown string
	switch in.Kind {
	case "http":
		if verr := s.checkSinkURL("url", in.HTTP.URL); verr != nil {
			return dbgen.AuditSink{}, "", verr
		}
		config, _ = json.Marshal(in.HTTP)
		raw, _ := secrettoken.NewOpaque()
		secret = "whsec_" + raw
		shown = secret
	case "s3":
		if verr := s.checkSinkURL("endpoint", in.S3.Endpoint); verr != nil {
			return dbgen.AuditSink{}, "", verr
		}
		if in.S3.Bucket == "" || in.S3.AccessKeyID == "" || in.SecretAccessKey == "" {
			return dbgen.AuditSink{}, "", validationError(FieldError{Field: "bucket", Message: "Bucket, access key ID and secret access key are required."})
		}
		if in.S3.Region == "" {
			in.S3.Region = "us-east-1"
		}
		config, _ = json.Marshal(in.S3)
		secret = in.SecretAccessKey
	default:
		return dbgen.AuditSink{}, "", validationError(FieldError{Field: "kind", Message: "Must be http or s3."})
	}
	id := newID()
	sealed, err := s.Sealer.Seal(ctx, []byte(secret), jobs.SinkAAD(id))
	if err != nil {
		return dbgen.AuditSink{}, "", err
	}
	var cursor = new(s.now())
	if in.FromBeginning {
		cursor = nil
	}
	sink, err := s.q.CreateAuditSink(ctx, dbgen.CreateAuditSinkParams{
		ID: id, ProjectID: project, Name: in.Name, Kind: in.Kind, Config: config, SecretEncrypted: sealed,
		Enabled: true, CursorOccurredAt: cursor, Now: s.now(),
	})
	if err != nil {
		return dbgen.AuditSink{}, "", fmt.Errorf("service: create sink: %w", err)
	}
	s.audit(ctx, meta, auditEntry{Actor: actor, Action: "audit_sink.created", TargetType: "audit_sink", TargetID: id.String(),
		Details: map[string]any{"kind": in.Kind}})
	return sink, shown, nil
}

// AdminListAuditSinks lists the project's sinks.
func (s *Service) AdminListAuditSinks(ctx context.Context) ([]dbgen.AuditSink, error) {
	out, err := s.q.ListAuditSinks(ctx, mustProject(ctx))
	if err != nil {
		return nil, fmt.Errorf("service: list sinks: %w", err)
	}
	return out, nil
}

// AdminSetAuditSinkEnabled pauses or resumes a sink; a resumed sink catches up.
func (s *Service) AdminSetAuditSinkEnabled(ctx context.Context, meta RequestMeta, actor Actor, id uuid.UUID, enabled bool) (dbgen.AuditSink, error) {
	sink, err := s.q.SetAuditSinkEnabled(ctx, dbgen.SetAuditSinkEnabledParams{ID: id, ProjectID: mustProject(ctx), Enabled: enabled, Now: s.now()})
	if notFound(err) {
		return sink, ErrNotFound
	} else if err != nil {
		return sink, fmt.Errorf("service: update sink: %w", err)
	}
	s.audit(ctx, meta, auditEntry{Actor: actor, Action: "audit_sink.updated", TargetType: "audit_sink", TargetID: id.String(),
		Details: map[string]any{"enabled": enabled}})
	return sink, nil
}

// AdminDeleteAuditSink removes a sink.
func (s *Service) AdminDeleteAuditSink(ctx context.Context, meta RequestMeta, actor Actor, id uuid.UUID) error {
	n, err := s.q.DeleteAuditSink(ctx, dbgen.DeleteAuditSinkParams{ID: id, ProjectID: mustProject(ctx)})
	if err != nil {
		return fmt.Errorf("service: delete sink: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	s.audit(ctx, meta, auditEntry{Actor: actor, Action: "audit_sink.deleted", TargetType: "audit_sink", TargetID: id.String()})
	return nil
}
