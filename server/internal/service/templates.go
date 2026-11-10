package service

import (
	"context"
	"fmt"
	"slices"

	"github.com/og-auth/og-auth/server/internal/db/dbgen"
	ogmail "github.com/og-auth/og-auth/server/internal/mail"
)

// TemplateStore serves dashboard-edited email templates to the renderer.
type TemplateStore struct{ q *dbgen.Queries }

// NewTemplateStore returns a store backed by the database.
func NewTemplateStore(q *dbgen.Queries) *TemplateStore { return &TemplateStore{q: q} }

// EmailTemplate implements mail.Store.
func (st *TemplateStore) EmailTemplate(ctx context.Context, kind string) (*ogmail.Override, error) {
	row, err := st.q.GetEmailTemplate(ctx, dbgen.GetEmailTemplateParams{Kind: kind, ProjectID: mustProject(ctx)})
	if notFound(err) {
		return nil, nil //nolint:nilnil // no override is a normal outcome
	} else if err != nil {
		return nil, err
	}
	return &ogmail.Override{Subject: row.Subject, Text: row.TextBody, HTML: row.HtmlBody}, nil
}

// sampleData fills previews and validation renders.
var sampleData = ogmail.Data{
	AppName: "Acme", Link: "https://app.example.com/?og_action=example&og_token=EXAMPLE",
	ExpiresIn: "24 hours", Detail: "Example detail",
}

// TemplateView is a template's built-in text and any override.
type TemplateView struct {
	Kind           string
	DefaultSubject string
	DefaultText    string
	Override       *dbgen.EmailTemplate
}

// AdminListTemplates lists every email template.
func (s *Service) AdminListTemplates(ctx context.Context) ([]TemplateView, error) {
	rows, err := s.q.ListEmailTemplates(ctx, mustProject(ctx))
	if err != nil {
		return nil, fmt.Errorf("service: list templates: %w", err)
	}
	var out []TemplateView
	for _, kind := range ogmail.Kinds() {
		subject, text, _ := ogmail.Default(kind)
		v := TemplateView{Kind: kind, DefaultSubject: subject, DefaultText: text}
		if i := slices.IndexFunc(rows, func(r dbgen.EmailTemplate) bool { return r.Kind == kind }); i >= 0 {
			v.Override = &rows[i]
		}
		out = append(out, v)
	}
	return out, nil
}

func knownKind(kind string) bool {
	_, _, ok := ogmail.Default(kind)
	return ok
}

// AdminPreviewTemplate renders kind with o applied, using sample data.
func (s *Service) AdminPreviewTemplate(ctx context.Context, kind string, o ogmail.Override) (ogmail.Message, error) {
	if !knownKind(kind) {
		return ogmail.Message{}, ErrNotFound
	}
	msg, err := s.Templates.RenderWith(ctx, kind, "preview@example.com", sampleData, o)
	if err != nil {
		return ogmail.Message{}, validationError(FieldError{Field: "template", Message: err.Error()})
	}
	return msg, nil
}

// AdminSetTemplate saves an override after checking it renders.
func (s *Service) AdminSetTemplate(ctx context.Context, meta RequestMeta, actor Actor, kind string, o ogmail.Override) (dbgen.EmailTemplate, error) {
	if _, err := s.AdminPreviewTemplate(ctx, kind, o); err != nil {
		return dbgen.EmailTemplate{}, err
	}
	for _, part := range []*string{o.Subject, o.Text, o.HTML} {
		if part != nil && len(*part) > 64<<10 {
			return dbgen.EmailTemplate{}, validationError(FieldError{Field: "template", Message: "Each part must be under 64 KB."})
		}
	}
	row, err := s.q.UpsertEmailTemplate(ctx, dbgen.UpsertEmailTemplateParams{ProjectID: mustProject(ctx),
		Kind: kind, Subject: o.Subject, TextBody: o.Text, HtmlBody: o.HTML, UpdatedBy: strPtr(actor.ID), Now: s.now(),
	})
	if err != nil {
		return dbgen.EmailTemplate{}, fmt.Errorf("service: save template: %w", err)
	}
	s.audit(ctx, meta, auditEntry{Actor: actor, Action: "email_template.updated", TargetType: "email_template", TargetID: kind})
	return row, nil
}

// AdminDeleteTemplate reverts kind to the built-in (or file) template.
func (s *Service) AdminDeleteTemplate(ctx context.Context, meta RequestMeta, actor Actor, kind string) error {
	if !knownKind(kind) {
		return ErrNotFound
	}
	if _, err := s.q.DeleteEmailTemplate(ctx, dbgen.DeleteEmailTemplateParams{Kind: kind, ProjectID: mustProject(ctx)}); err != nil {
		return fmt.Errorf("service: delete template: %w", err)
	}
	s.audit(ctx, meta, auditEntry{Actor: actor, Action: "email_template.reset", TargetType: "email_template", TargetID: kind})
	return nil
}
