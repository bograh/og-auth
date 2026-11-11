package httpapi

import (
	"encoding/json"
	"time"

	openapi_types "github.com/oapi-codegen/runtime/types"

	"github.com/og-auth/og-auth/server/internal/api"
	"github.com/og-auth/og-auth/server/internal/db/dbgen"
	"github.com/og-auth/og-auth/server/internal/geo"
	"github.com/og-auth/og-auth/server/internal/service"
)

func metadata(raw []byte) api.Metadata {
	m := api.Metadata{}
	_ = json.Unmarshal(raw, &m)
	return m
}

func toUser(u dbgen.User, mfaEnabled bool) api.User {
	return api.User{
		Id: u.ID, Email: openapi_types.Email(u.Email), EmailVerified: u.EmailVerifiedAt != nil,
		Phone: u.Phone, PhoneVerified: boolPtr(u.PhoneVerifiedAt != nil), DisplayName: u.DisplayName, AvatarUrl: u.AvatarUrl, Locale: u.Locale,
		Status: api.UserStatus(u.Status), MfaEnabled: mfaEnabled,
		PublicMetadata: metadata(u.PublicMetadata), CreatedAt: u.CreatedAt,
	}
}

func toAdminUser(d *service.UserDetail) api.AdminUser {
	u := d.User
	out := api.AdminUser{
		Id: u.ID, Email: openapi_types.Email(u.Email), EmailVerified: u.EmailVerifiedAt != nil, EmailVerifiedAt: u.EmailVerifiedAt,
		Phone: u.Phone, DisplayName: u.DisplayName, AvatarUrl: u.AvatarUrl, Locale: u.Locale,
		Status: api.UserStatus(u.Status), MfaEnabled: d.MFAEnabled, AdminRole: u.AdminRole,
		PublicMetadata: metadata(u.PublicMetadata), PrivateMetadata: metadata(u.PrivateMetadata), ServerMetadata: metadata(u.ServerMetadata),
		CreatedAt: u.CreatedAt, UpdatedAt: u.UpdatedAt, DeletedAt: u.DeletedAt,
	}
	if d.Identities != nil {
		ids := make([]api.Identity, len(d.Identities))
		for i, id := range d.Identities {
			ids[i] = api.Identity{Id: id.ID, Provider: id.Provider, ProviderEmail: id.ProviderEmail, CreatedAt: id.CreatedAt}
		}
		out.Identities = &ids
	}
	return out
}

// toAdminUserRow is toAdminUser for list rows, which omit identities.
func toAdminUserRow(u dbgen.User) api.AdminUser {
	return toAdminUser(&service.UserDetail{User: u})
}

func toSession(s dbgen.Session, current bool) api.Session {
	out := api.Session{
		Id: s.ID, UserId: s.UserID, AppId: s.AppID, Amr: s.Amr, Current: current,
		UserAgent: s.UserAgent, DeviceLabel: s.DeviceLabel,
		CreatedAt: s.CreatedAt, LastActiveAt: s.LastActiveAt, ExpiresAt: minTime(s.ExpiresAt, s.IdleExpiresAt),
		RevokedAt: s.RevokedAt,
	}
	if s.Ip != nil {
		ip := s.Ip.String()
		out.Ip = &ip
	}
	if loc := geo.Describe(s.Geo); loc != "" {
		out.Location = &loc
	}
	if s.RevokedReason != nil {
		reason := api.RevocationReason(*s.RevokedReason)
		out.RevokedReason = &reason
	}
	impersonated := s.ImpersonatorID != nil
	out.Impersonated, out.OrgId = &impersonated, s.OrgID
	return out
}

func toSessionList(sessions []dbgen.Session, currentID [16]byte) api.SessionList {
	out := api.SessionList{Data: make([]api.Session, len(sessions))}
	for i, s := range sessions {
		out.Data[i] = toSession(s, s.ID == currentID)
	}
	return out
}

func toFactor(f dbgen.MfaFactor) api.MfaFactor {
	return api.MfaFactor{
		Id: f.ID, Type: api.MfaFactorType(f.Type), Name: f.Name, Verified: f.VerifiedAt != nil,
		LastUsedAt: f.LastUsedAt, CreatedAt: f.CreatedAt,
	}
}

func toApp(a dbgen.App) api.App {
	var ts api.TokenSettings
	_ = json.Unmarshal(a.TokenSettings, &ts)
	return api.App{
		Id: a.ID, Name: a.Name, Type: api.AppType(a.Type), RedirectUris: a.RedirectUris, AllowedOrigins: a.AllowedOrigins,
		TokenSettings: ts, AppUrl: a.AppUrl, CreatedAt: a.CreatedAt, UpdatedAt: a.UpdatedAt,
		HasClientSecret: boolPtr(a.ClientSecretHash != nil),
		MaxSessions:     intPtr(a.MaxSessions), SessionLimitPolicy: (*api.AppSessionLimitPolicy)(&a.SessionLimitPolicy),
		MfaPolicy: (*api.AppMfaPolicy)(&a.MfaPolicy),
		Audience:  a.Audience, AllowedScopes: &a.AllowedScopes,
	}
}

func boolPtr(b bool) *bool { return &b }

// toProvider never includes the client secret.
func toProvider(p dbgen.OauthProvider) api.OAuthProvider {
	var set struct {
		Tenant string `json:"tenant"`
		TeamID string `json:"team_id"`
		KeyID  string `json:"key_id"`
	}
	_ = json.Unmarshal(p.Settings, &set)
	opt := func(v string) *string {
		if v == "" {
			return nil
		}
		return &v
	}
	return api.OAuthProvider{
		Id: p.ID, Type: api.ProviderType(p.Type), ClientId: p.ClientID, Scopes: p.Scopes, Enabled: p.Enabled,
		CreatedAt: p.CreatedAt, UpdatedAt: p.UpdatedAt, Slug: p.Slug, Name: p.Name, Issuer: p.Issuer,
		Tenant: opt(set.Tenant), TeamId: opt(set.TeamID), KeyId: opt(set.KeyID),
	}
}

// toAPIKey never includes the key hash.
func toAPIKey(k dbgen.ApiKey) api.ApiKey {
	return api.ApiKey{
		Id: k.ID, Name: k.Name, Prefix: k.Prefix, Scopes: k.Scopes,
		ExpiresAt: k.ExpiresAt, LastUsedAt: k.LastUsedAt, RevokedAt: k.RevokedAt, CreatedAt: k.CreatedAt,
	}
}

func toAuditEvent(e dbgen.AuditEvent) api.AuditEvent {
	out := api.AuditEvent{
		Id: e.ID, OccurredAt: e.OccurredAt, ActorType: api.AuditEventActorType(e.ActorType), ActorId: e.ActorID,
		Action: e.Action, TargetType: e.TargetType, TargetId: e.TargetID, UserAgent: e.UserAgent,
		RequestId: e.RequestID, Result: api.AuditResult(e.Result), Details: metadata(e.Details),
	}
	if e.Ip != nil {
		ip := e.Ip.String()
		out.Ip = &ip
	}
	return out
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func toOrg(o dbgen.Organization) api.Organization {
	return api.Organization{Id: o.ID, Name: o.Name, Slug: o.Slug, Metadata: metadata(o.Metadata), RequiresMfa: &o.RequiresMfa, CreatedAt: o.CreatedAt}
}

func intPtr(p *int32) *int {
	if p == nil {
		return nil
	}
	v := int(*p)
	return &v
}
