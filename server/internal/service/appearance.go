package service

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"unicode"

	"github.com/google/uuid"

	"github.com/og-auth/og-auth/server/internal/db/dbgen"
)

// Appearance brands an app's sign-in pages (GAP-031, UI-3): the hosted
// pages apply it, and the SDK components can. It is public: it is served
// with the app's public information.
type Appearance struct {
	LogoURL          string `json:"logo_url,omitempty"`
	ColorPrimary     string `json:"color_primary,omitempty"`
	ColorPrimaryText string `json:"color_primary_text,omitempty"`
	ColorBackground  string `json:"color_background,omitempty"`
	// Locale is the pages' language tag (BCP 47), e.g. "fr" or "pt-BR".
	Locale string `json:"locale,omitempty"`
	// Strings replace the components' English text, by key (see the React
	// SDK's strings). Texts with values use {1}, {2}… placeholders.
	Strings map[string]string `json:"strings,omitempty"`
}

var (
	colorRE     = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)
	localeRE    = regexp.MustCompile(`^[a-z]{2,3}(-[A-Za-z0-9]{2,8}){0,2}$`)
	stringKeyRE = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9]{0,63}$`)
)

func (s *Service) checkAppearance(a Appearance) *Error {
	var errs []FieldError
	bad := func(field, msg string) { errs = append(errs, FieldError{Field: field, Message: msg}) }
	if a.LogoURL != "" {
		if verr := s.checkURL("logo_url", a.LogoURL, false); verr != nil {
			errs = append(errs, verr.Fields...)
		}
	}
	for field, c := range map[string]string{"color_primary": a.ColorPrimary, "color_primary_text": a.ColorPrimaryText, "color_background": a.ColorBackground} {
		if c != "" && !colorRE.MatchString(c) {
			bad(field, "Use a colour such as #1d4ed8.")
		}
	}
	if a.Locale != "" && !localeRE.MatchString(a.Locale) {
		bad("locale", "Use a language tag such as fr or pt-BR.")
	}
	if len(a.Strings) > 200 {
		bad("strings", "At most 200 texts.")
	}
	for k, v := range a.Strings {
		if !stringKeyRE.MatchString(k) {
			bad("strings", fmt.Sprintf("%q is not a text key.", k))
			break
		}
		if v == "" || len(v) > 500 || strings.IndexFunc(v, unicode.IsControl) >= 0 {
			bad("strings."+k, "Use 1–500 characters on one line.")
			break
		}
	}
	if len(errs) > 0 {
		return validationError(errs...)
	}
	return nil
}

// AdminGetAppAppearance returns an app's appearance.
func (s *Service) AdminGetAppAppearance(ctx context.Context, id uuid.UUID) (*Appearance, error) {
	app, err := s.q.GetProjectApp(ctx, dbgen.GetProjectAppParams{ID: id, ProjectID: mustProject(ctx)})
	if notFound(err) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, fmt.Errorf("service: load app: %w", err)
	}
	var a Appearance
	_ = json.Unmarshal(app.Appearance, &a)
	return &a, nil
}

// AdminSetAppAppearance replaces an app's appearance.
func (s *Service) AdminSetAppAppearance(ctx context.Context, meta RequestMeta, actor Actor, id uuid.UUID, a Appearance) (*Appearance, error) {
	a.LogoURL = strings.TrimSpace(a.LogoURL)
	if verr := s.checkAppearance(a); verr != nil {
		return nil, verr
	}
	raw, err := json.Marshal(a)
	if err != nil {
		return nil, fmt.Errorf("service: encode appearance: %w", err)
	}
	defer s.forgetApps()
	if _, err := s.q.SetAppAppearance(ctx, dbgen.SetAppAppearanceParams{ID: id, ProjectID: mustProject(ctx), Appearance: raw, Now: s.now()}); notFound(err) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, fmt.Errorf("service: save appearance: %w", err)
	}
	s.audit(ctx, meta, auditEntry{Actor: actor, Action: "app.appearance_updated", TargetType: "app", TargetID: id.String()})
	return &a, nil
}
