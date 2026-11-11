package service

import (
	"context"
	"encoding/json"
	"fmt"
	"net/mail"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/og-auth/og-auth/server/internal/db/dbgen"
	"github.com/og-auth/og-auth/server/internal/password"
)

// Per-project settings (GAP-021). A project may override a short, explicit
// list of deployment settings; everything else (rate limits, Argon2 cost,
// the breach check, trusted proxies) stays deployment-wide because it
// protects the shared servers rather than one project's users.

// ProjectSettings are a project's overrides. A nil field means the
// deployment's value.
type ProjectSettings struct {
	// EmailFrom is the sender address for the project's email. The email
	// provider must accept it (a verified domain or address).
	EmailFrom *string `json:"email_from,omitempty"`
	// PasswordMinLength raises the minimum password length (10 to 128).
	PasswordMinLength *int `json:"password_min_length,omitempty"`
	// Lifetimes in seconds; an app's own token settings still win.
	AccessTTL          *int `json:"access_ttl,omitempty"`
	RefreshTTL         *int `json:"refresh_ttl,omitempty"`
	SessionAbsoluteTTL *int `json:"session_absolute_ttl,omitempty"`
	SessionIdleTTL     *int `json:"session_idle_ttl,omitempty"`
	// NewDeviceAlerts and AutoLinkVerifiedEmail override security.*.
	NewDeviceAlerts       *bool `json:"new_device_alerts,omitempty"`
	AutoLinkVerifiedEmail *bool `json:"auto_link_verified_email,omitempty"`
	// WebAuthnRPID is the passkey relying-party ID for the project's apps.
	WebAuthnRPID *string `json:"webauthn_rp_id,omitempty"`
	// MaxSessions limits a user's live sessions across all of the
	// project's apps (1 to 1000), on top of any app's own limit.
	MaxSessions *int `json:"max_sessions,omitempty"`
	// SessionLimitPolicy is evict_oldest (default) or deny.
	SessionLimitPolicy *string `json:"session_limit_policy,omitempty"`
}

// EffectiveSettings are the values in force for a project.
type EffectiveSettings struct {
	EmailFrom             string `json:"email_from"`
	PasswordMinLength     int    `json:"password_min_length"`
	AccessTTL             int    `json:"access_ttl"`
	RefreshTTL            int    `json:"refresh_ttl"`
	SessionAbsoluteTTL    int    `json:"session_absolute_ttl"`
	SessionIdleTTL        int    `json:"session_idle_ttl"`
	NewDeviceAlerts       bool   `json:"new_device_alerts"`
	AutoLinkVerifiedEmail bool   `json:"auto_link_verified_email"`
	WebAuthnRPID          string `json:"webauthn_rp_id"`
	MaxSessions           *int   `json:"max_sessions"`
	SessionLimitPolicy    string `json:"session_limit_policy"`
}

func (s *Service) deploymentSettings() EffectiveSettings {
	t := s.Config.Tokens
	return EffectiveSettings{
		EmailFrom: s.Config.Email.From, PasswordMinLength: password.MinLength,
		AccessTTL: int(t.AccessTTL.Seconds()), RefreshTTL: int(t.RefreshTTL.Seconds()),
		SessionAbsoluteTTL: int(t.SessionAbsoluteTTL.Seconds()), SessionIdleTTL: int(t.SessionIdleTTL.Seconds()),
		NewDeviceAlerts: s.Config.Security.NewDeviceAlerts, AutoLinkVerifiedEmail: s.Config.Security.AutoLinkVerifiedEmail,
		WebAuthnRPID: s.Config.RPID(), SessionLimitPolicy: "evict_oldest",
	}
}

func (e EffectiveSettings) overlay(p ProjectSettings) EffectiveSettings {
	set := func(dst *int, v *int) {
		if v != nil {
			*dst = *v
		}
	}
	if p.EmailFrom != nil {
		e.EmailFrom = *p.EmailFrom
	}
	set(&e.PasswordMinLength, p.PasswordMinLength)
	set(&e.AccessTTL, p.AccessTTL)
	set(&e.RefreshTTL, p.RefreshTTL)
	set(&e.SessionAbsoluteTTL, p.SessionAbsoluteTTL)
	set(&e.SessionIdleTTL, p.SessionIdleTTL)
	if p.NewDeviceAlerts != nil {
		e.NewDeviceAlerts = *p.NewDeviceAlerts
	}
	if p.AutoLinkVerifiedEmail != nil {
		e.AutoLinkVerifiedEmail = *p.AutoLinkVerifiedEmail
	}
	if p.WebAuthnRPID != nil {
		e.WebAuthnRPID = *p.WebAuthnRPID
	}
	if p.MaxSessions != nil {
		e.MaxSessions = p.MaxSessions
	}
	if p.SessionLimitPolicy != nil {
		e.SessionLimitPolicy = *p.SessionLimitPolicy
	}
	return e
}

// validate checks each override; hosts are the hosts the project is
// served on, for the passkey relying-party ID.
func (p ProjectSettings) validate(hosts []string) *Error {
	var errs []FieldError
	bad := func(field, msg string) { errs = append(errs, FieldError{Field: field, Message: msg}) }
	if p.EmailFrom != nil {
		if a, err := mail.ParseAddress(*p.EmailFrom); err != nil || a.Address == "" || strings.ContainsAny(*p.EmailFrom, "\r\n") {
			bad("email_from", "Use an address such as \"Acme <no-reply@acme.com>\".")
		}
	}
	if v := p.MaxSessions; v != nil && (*v < 1 || *v > 1000) {
		bad("max_sessions", "Use a limit from 1 to 1000.")
	}
	if v := p.SessionLimitPolicy; v != nil && *v != "evict_oldest" && *v != "deny" {
		bad("session_limit_policy", "Must be evict_oldest or deny.")
	}
	if v := p.PasswordMinLength; v != nil && (*v < password.MinLength || *v > 128) {
		bad("password_min_length", fmt.Sprintf("Use a length from %d to 128.", password.MinLength))
	}
	ttl := func(field string, v *int, lo, hi time.Duration) {
		if v != nil && (time.Duration(*v)*time.Second < lo || time.Duration(*v)*time.Second > hi) {
			bad(field, fmt.Sprintf("Use from %d to %d seconds.", int(lo.Seconds()), int(hi.Seconds())))
		}
	}
	ttl("access_ttl", p.AccessTTL, time.Minute, time.Hour)
	ttl("refresh_ttl", p.RefreshTTL, time.Hour, 365*24*time.Hour)
	ttl("session_absolute_ttl", p.SessionAbsoluteTTL, time.Hour, 365*24*time.Hour)
	ttl("session_idle_ttl", p.SessionIdleTTL, 5*time.Minute, 365*24*time.Hour)
	if p.WebAuthnRPID != nil {
		rp := strings.ToLower(*p.WebAuthnRPID)
		ok := false
		for _, h := range hosts {
			if h == rp || strings.HasSuffix(h, "."+rp) {
				ok = true
			}
		}
		if !ok || rp == "" || strings.ContainsAny(rp, ":/ ") {
			bad("webauthn_rp_id", "Use the server's host name, or a parent domain of it.")
		}
	}
	if len(errs) > 0 {
		return validationError(errs...)
	}
	return nil
}

// projectConf is what the service caches about a project.
type projectConf struct {
	id        uuid.UUID
	slug      string
	ownIssuer bool
	domain    string // custom domain, lower case; "" for none
	settings  ProjectSettings
}

// projectCache holds every project's configuration. Settings are read on
// hot paths (token issuance runs inside transactions, which must never
// wait on the pool), so a cached copy is served while a background reload
// runs; only a cold cache loads synchronously. Other nodes see a change
// within projectCacheTTL.
type projectCache struct {
	mu         sync.Mutex
	byID       map[uuid.UUID]*projectConf
	at         time.Time
	refreshing bool
}

const projectCacheTTL = 15 * time.Second

func (s *Service) projectConfs(ctx context.Context) (map[uuid.UUID]*projectConf, error) {
	c := &s.projects
	c.mu.Lock()
	byID, age := c.byID, time.Since(c.at)
	switch {
	case byID != nil && age < projectCacheTTL:
		c.mu.Unlock()
		return byID, nil
	case byID != nil:
		if !c.refreshing {
			c.refreshing = true
			go func() {
				ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
				defer cancel()
				_, _ = s.loadProjectConfs(ctx)
				c.mu.Lock()
				c.refreshing = false
				c.mu.Unlock()
			}()
		}
		c.mu.Unlock()
		return byID, nil
	}
	c.mu.Unlock()
	return s.loadProjectConfs(ctx)
}

func (s *Service) loadProjectConfs(ctx context.Context) (map[uuid.UUID]*projectConf, error) {
	rows, err := s.q.ListProjects(ctx)
	if err != nil {
		return nil, fmt.Errorf("service: load projects: %w", err)
	}
	out := make(map[uuid.UUID]*projectConf, len(rows))
	for _, r := range rows {
		out[r.ID] = toProjectConf(r)
	}
	s.projects.mu.Lock()
	s.projects.byID, s.projects.at = out, time.Now()
	s.projects.mu.Unlock()
	return out, nil
}

func toProjectConf(r dbgen.Project) *projectConf {
	pc := &projectConf{id: r.ID, slug: r.Slug, ownIssuer: r.OwnIssuer}
	if r.CustomDomain != nil {
		pc.domain = strings.ToLower(*r.CustomDomain)
	}
	_ = json.Unmarshal(r.Settings, &pc.settings)
	return pc
}

// WarmProjects loads the project cache, so requests never do it inside a
// transaction. Called at startup.
func (s *Service) WarmProjects(ctx context.Context) error {
	_, err := s.loadProjectConfs(ctx)
	return err
}

// invalidateProjects makes the next read reload, after a local change.
func (s *Service) invalidateProjects(ctx context.Context) {
	if _, err := s.loadProjectConfs(context.WithoutCancel(ctx)); err != nil {
		s.projects.mu.Lock()
		s.projects.byID = nil
		s.projects.mu.Unlock()
	}
}

// projectConf returns a project's configuration, or nil if unknown.
func (s *Service) projectConf(ctx context.Context, id uuid.UUID) *projectConf {
	confs, err := s.projectConfs(ctx)
	if err != nil {
		return nil
	}
	return confs[id]
}

// settingsFor returns the settings in force for a project.
func (s *Service) settingsFor(ctx context.Context, project uuid.UUID) EffectiveSettings {
	e := s.deploymentSettings()
	if pc := s.projectConf(ctx, project); pc != nil {
		e = e.overlay(pc.settings)
	}
	return e
}

// settings returns the settings in force for ctx's project.
func (s *Service) settings(ctx context.Context) EffectiveSettings {
	return s.settingsFor(ctx, mustProject(ctx))
}

// projectHosts are the host names a project is served on.
func (s *Service) projectHosts(ctx context.Context, project uuid.UUID) []string {
	var out []string
	if u, err := url.Parse(s.Config.Issuer()); err == nil && u.Hostname() != "" {
		out = append(out, strings.ToLower(u.Hostname()))
	}
	if pc := s.projectConf(ctx, project); pc != nil && pc.domain != "" {
		out = append(out, pc.domain)
	}
	return out
}

// ProjectSettingsView is a project's overrides with the values in force
// and the deployment's defaults.
type ProjectSettingsView struct {
	Overrides ProjectSettings   `json:"overrides"`
	Effective EffectiveSettings `json:"effective"`
	Defaults  EffectiveSettings `json:"defaults"`
}

func (s *Service) settingsView(p dbgen.Project) ProjectSettingsView {
	pc := toProjectConf(p)
	d := s.deploymentSettings()
	return ProjectSettingsView{Overrides: pc.settings, Effective: d.overlay(pc.settings), Defaults: d}
}

// AdminGetProjectSettings returns the current project's settings.
func (s *Service) AdminGetProjectSettings(ctx context.Context) (*ProjectSettingsView, error) {
	p, err := s.CurrentProject(ctx)
	if err != nil {
		return nil, err
	}
	v := s.settingsView(p)
	return &v, nil
}

// AdminSetProjectSettings replaces the current project's overrides.
func (s *Service) AdminSetProjectSettings(ctx context.Context, meta RequestMeta, actor Actor, in ProjectSettings) (*ProjectSettingsView, error) {
	id, err := projectOf(ctx)
	if err != nil {
		return nil, err
	}
	if in.EmailFrom != nil {
		trimmed := strings.TrimSpace(*in.EmailFrom)
		in.EmailFrom = &trimmed
	}
	if in.WebAuthnRPID != nil {
		lower := strings.ToLower(strings.TrimSpace(*in.WebAuthnRPID))
		in.WebAuthnRPID = &lower
	}
	if verr := in.validate(s.projectHosts(ctx, id)); verr != nil {
		return nil, verr
	}
	raw, err := json.Marshal(in)
	if err != nil {
		return nil, fmt.Errorf("service: encode settings: %w", err)
	}
	p, err := s.q.SetProjectSettings(ctx, dbgen.SetProjectSettingsParams{ID: id, Settings: raw, Now: s.now()})
	if err != nil {
		return nil, fmt.Errorf("service: save settings: %w", err)
	}
	s.invalidateProjects(ctx)
	s.audit(ctx, meta, auditEntry{Actor: actor, Action: "project.settings_updated", TargetType: "project", TargetID: id.String(),
		Details: map[string]any{"settings": json.RawMessage(raw)}})
	v := s.settingsView(p)
	return &v, nil
}
