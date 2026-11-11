package service

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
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
	Name    string
	Kind    string // http, s3, splunk or datadog
	HTTP    siem.HTTPConfig
	S3      siem.S3Config
	Splunk  siem.SplunkConfig
	Datadog siem.DatadogConfig
	// SecretAccessKey is the S3 secret; HTTP sinks get a signing secret.
	SecretAccessKey string
	// Token is the Splunk HEC token or the Datadog API key.
	Token string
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
		keyless := in.S3.AccessKeyID == "" && in.SecretAccessKey == ""
		switch {
		case in.S3.Bucket == "":
			return dbgen.AuditSink{}, "", validationError(FieldError{Field: "bucket", Message: "Enter the bucket."})
		case keyless && !s.Config.Audit.S3InstanceCredentials:
			return dbgen.AuditSink{}, "", validationError(FieldError{Field: "access_key_id", Message: "Enter an access key ID and secret access key."})
		case !keyless && (in.S3.AccessKeyID == "" || in.SecretAccessKey == ""):
			return dbgen.AuditSink{}, "", validationError(FieldError{Field: "access_key_id", Message: "Give both the access key ID and the secret access key."})
		}
		if in.S3.Region == "" {
			in.S3.Region = "us-east-1"
		}
		config, _ = json.Marshal(in.S3)
		secret = in.SecretAccessKey
	case "splunk":
		if verr := s.checkSinkURL("url", in.Splunk.URL); verr != nil {
			return dbgen.AuditSink{}, "", verr
		}
		if in.Token == "" || len(in.Token) > 256 {
			return dbgen.AuditSink{}, "", validationError(FieldError{Field: "token", Message: "Enter the HTTP Event Collector token."})
		}
		config, _ = json.Marshal(in.Splunk)
		secret = in.Token
	case "datadog":
		if !datadogSite.MatchString(in.Datadog.Site) {
			return dbgen.AuditSink{}, "", validationError(FieldError{Field: "site", Message: "Enter your Datadog site, such as datadoghq.com or datadoghq.eu."})
		}
		if in.Datadog.URL != "" && s.Config.IsProduction() {
			return dbgen.AuditSink{}, "", validationError(FieldError{Field: "url", Message: "The intake URL comes from the site."})
		}
		if in.Token == "" || len(in.Token) > 256 {
			return dbgen.AuditSink{}, "", validationError(FieldError{Field: "token", Message: "Enter a Datadog API key."})
		}
		config, _ = json.Marshal(in.Datadog)
		secret = in.Token
	default:
		return dbgen.AuditSink{}, "", validationError(FieldError{Field: "kind", Message: "Must be http, s3, splunk or datadog."})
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

var datadogSite = regexp.MustCompile(`^([a-z0-9-]+\.)?(datadoghq\.com|datadoghq\.eu|ddog-gov\.com)$`)
