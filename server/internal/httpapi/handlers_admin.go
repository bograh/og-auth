package httpapi

import (
	"encoding/json"
	"net/http"
	"slices"
	"time"

	"github.com/og-auth/og-auth/server/internal/api"
	"github.com/og-auth/og-auth/server/internal/service"
)

func optStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// userInput reads the fields shared by admin create and update.
func userInput(body patch) (service.AdminUserInput, bool) {
	var in service.AdminUserInput
	ok := body.get("email", &in.Email) && body.get("password", &in.Password) &&
		body.get("email_verified", &in.EmailVerified) && body.get("status", &in.Status)
	var ok1, ok2, ok3, ok4 bool
	in.Phone, ok1 = body.str("phone")
	in.DisplayName, ok2 = body.str("display_name")
	in.AvatarURL, ok3 = body.str("avatar_url")
	in.Locale, ok4 = body.str("locale")
	in.PublicMetadata, in.PrivateMetadata, in.ServerMetadata = body.raw("public_metadata"), body.raw("private_metadata"), body.raw("server_metadata")
	return in, ok && ok1 && ok2 && ok3 && ok4
}

// AdminListUsers handles GET /v1/admin/users.
func (s *Server) AdminListUsers(w http.ResponseWriter, r *http.Request, params api.AdminListUsersParams) {
	if _, ok := s.admin(w, r, service.ScopeUsersRead); !ok {
		return
	}
	f := service.UserFilter{
		Query: optStr(params.Q), Provider: optStr(params.Provider), Cursor: optStr(params.Cursor),
		CreatedAfter: params.CreatedAfter, CreatedBefore: params.CreatedBefore,
	}
	if params.Status != nil {
		f.Status = string(*params.Status)
	}
	if params.Limit != nil {
		f.Limit = *params.Limit
	}
	users, next, err := s.deps.Service.AdminListUsers(r.Context(), f)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := api.AdminUserList{Data: make([]api.AdminUser, len(users))}
	for i, u := range users {
		out.Data[i] = toAdminUserRow(u)
	}
	if next != "" {
		out.NextCursor = &next
	}
	writeJSON(w, http.StatusOK, out)
}

// AdminCreateUser handles POST /v1/admin/users.
func (s *Server) AdminCreateUser(w http.ResponseWriter, r *http.Request, params api.AdminCreateUserParams) {
	s.idempotent(w, r, params.IdempotencyKey, s.adminCreateUser)
}

func (s *Server) adminCreateUser(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w, r, service.ScopeUsersWrite)
	if !ok {
		return
	}
	var body patch
	if !s.decode(w, r, &body) {
		return
	}
	in, ok := userInput(body)
	if !ok {
		s.fail(w, r, errBadBody)
		return
	}
	in.Status = nil // status follows email_verified on create
	user, err := s.deps.Service.AdminCreateUser(r.Context(), s.meta(r), a.Actor, in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, toAdminUser(user))
}

// AdminGetUser handles GET /v1/admin/users/{user_id}.
func (s *Server) AdminGetUser(w http.ResponseWriter, r *http.Request, userID api.UserId) {
	if _, ok := s.admin(w, r, service.ScopeUsersRead); !ok {
		return
	}
	user, err := s.deps.Service.AdminGetUser(r.Context(), userID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toAdminUser(user))
}

// AdminUpdateUser handles PATCH /v1/admin/users/{user_id}.
func (s *Server) AdminUpdateUser(w http.ResponseWriter, r *http.Request, userID api.UserId) {
	a, ok := s.admin(w, r, service.ScopeUsersWrite)
	if !ok {
		return
	}
	var body patch
	if !s.decode(w, r, &body) {
		return
	}
	in, ok := userInput(body)
	if !ok {
		s.fail(w, r, errBadBody)
		return
	}
	in.Password = nil // passwords are never set through update
	user, err := s.deps.Service.AdminUpdateUser(r.Context(), s.meta(r), a.Actor, userID, in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toAdminUser(user))
}

// AdminDeleteUser handles DELETE /v1/admin/users/{user_id}.
func (s *Server) AdminDeleteUser(w http.ResponseWriter, r *http.Request, userID api.UserId, params api.AdminDeleteUserParams) {
	a, ok := s.admin(w, r, service.ScopeUsersWrite)
	if !ok {
		return
	}
	hard := params.Hard != nil && *params.Hard
	if err := s.deps.Service.AdminDeleteUser(r.Context(), s.meta(r), a.Actor, userID, hard); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// AdminListUserSessions handles GET /v1/admin/users/{user_id}/sessions.
func (s *Server) AdminListUserSessions(w http.ResponseWriter, r *http.Request, userID api.UserId, params api.AdminListUserSessionsParams) {
	if _, ok := s.admin(w, r, service.ScopeSessionsRead); !ok {
		return
	}
	sessions, err := s.deps.Service.AdminListUserSessions(r.Context(), userID, params.IncludeRevoked != nil && *params.IncludeRevoked)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toSessionList(sessions, [16]byte{}))
}

// AdminRevokeUserSessions handles DELETE /v1/admin/users/{user_id}/sessions.
func (s *Server) AdminRevokeUserSessions(w http.ResponseWriter, r *http.Request, userID api.UserId) {
	a, ok := s.admin(w, r, service.ScopeSessionsWrite)
	if !ok {
		return
	}
	if err := s.deps.Service.AdminRevokeUserSessions(r.Context(), s.meta(r), a.Actor, userID); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// AdminRevokeSession handles DELETE /v1/admin/sessions/{sid}.
func (s *Server) AdminRevokeSession(w http.ResponseWriter, r *http.Request, sid api.SessionId) {
	a, ok := s.admin(w, r, service.ScopeSessionsWrite)
	if !ok {
		return
	}
	if err := s.deps.Service.AdminRevokeSession(r.Context(), s.meta(r), a.Actor, sid); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func appInput(body patch) (service.AppInput, bool) {
	var in service.AppInput
	ok := body.get("name", &in.Name) && body.get("type", &in.Type) &&
		body.get("redirect_uris", &in.RedirectURIs) && body.get("allowed_origins", &in.AllowedOrigins)
	var okURL bool
	in.AppURL, okURL = body.str("app_url")
	in.TokenSettings = body.raw("token_settings")
	okLimit := true
	if raw, set := body["max_sessions"]; set {
		var n *int32
		okLimit = json.Unmarshal(raw, &n) == nil
		in.MaxSessions = &n
	}
	ok = ok && body.get("session_limit_policy", &in.SessionLimitPolicy) && body.get("mfa_policy", &in.MFAPolicy) &&
		body.get("allowed_scopes", &in.AllowedScopes)
	if _, set := body["audience"]; set {
		var a *string
		ok = ok && body.get("audience", &a)
		in.Audience = &a
	}
	return in, ok && okURL && okLimit
}

// AdminListApps handles GET /v1/admin/apps.
func (s *Server) AdminListApps(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.admin(w, r, service.ScopeAppsRead); !ok {
		return
	}
	apps, err := s.deps.Service.AdminListApps(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := api.AppList{Data: make([]api.App, len(apps))}
	for i, a := range apps {
		out.Data[i] = toApp(a)
	}
	writeJSON(w, http.StatusOK, out)
}

// AdminCreateApp handles POST /v1/admin/apps.
func (s *Server) AdminCreateApp(w http.ResponseWriter, r *http.Request, params api.AdminCreateAppParams) {
	s.idempotent(w, r, params.IdempotencyKey, s.adminCreateApp)
}

func (s *Server) adminCreateApp(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w, r, service.ScopeAppsWrite)
	if !ok {
		return
	}
	var body patch
	if !s.decode(w, r, &body) {
		return
	}
	in, ok := appInput(body)
	if !ok {
		s.fail(w, r, errBadBody)
		return
	}
	app, err := s.deps.Service.AdminCreateApp(r.Context(), s.meta(r), a.Actor, in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, toApp(app))
}

// AdminGetApp handles GET /v1/admin/apps/{app_id}.
func (s *Server) AdminGetApp(w http.ResponseWriter, r *http.Request, appID api.AppId) {
	if _, ok := s.admin(w, r, service.ScopeAppsRead); !ok {
		return
	}
	app, err := s.deps.Service.AdminGetApp(r.Context(), appID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toApp(app))
}

// AdminUpdateApp handles PATCH /v1/admin/apps/{app_id}.
func (s *Server) AdminUpdateApp(w http.ResponseWriter, r *http.Request, appID api.AppId) {
	a, ok := s.admin(w, r, service.ScopeAppsWrite)
	if !ok {
		return
	}
	var body patch
	if !s.decode(w, r, &body) {
		return
	}
	in, ok := appInput(body)
	if !ok {
		s.fail(w, r, errBadBody)
		return
	}
	in.Type = nil // an app's type is fixed at creation
	app, err := s.deps.Service.AdminUpdateApp(r.Context(), s.meta(r), a.Actor, appID, in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toApp(app))
}

// AdminDeleteApp handles DELETE /v1/admin/apps/{app_id}.
func (s *Server) AdminDeleteApp(w http.ResponseWriter, r *http.Request, appID api.AppId) {
	a, ok := s.admin(w, r, service.ScopeAppsWrite)
	if !ok {
		return
	}
	if err := s.deps.Service.AdminDeleteApp(r.Context(), s.meta(r), a.Actor, appID); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func providerInput(body patch) (service.ProviderInput, bool) {
	var in service.ProviderInput
	ok := body.get("type", &in.Type) && body.get("client_id", &in.ClientID) && body.get("client_secret", &in.ClientSecret) &&
		body.get("scopes", &in.Scopes) && body.get("enabled", &in.Enabled) &&
		body.get("slug", &in.Slug) && body.get("name", &in.Name) && body.get("issuer", &in.Issuer) &&
		body.get("tenant", &in.Tenant) && body.get("team_id", &in.TeamID) && body.get("key_id", &in.KeyID)
	return in, ok
}

// AdminListProviders handles GET /v1/admin/providers.
func (s *Server) AdminListProviders(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.admin(w, r, service.ScopeProvidersRead); !ok {
		return
	}
	providers, err := s.deps.Service.AdminListProviders(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := api.ProviderList{Data: make([]api.OAuthProvider, len(providers))}
	for i, p := range providers {
		out.Data[i] = toProvider(p)
	}
	writeJSON(w, http.StatusOK, out)
}

// AdminCreateProvider handles POST /v1/admin/providers.
func (s *Server) AdminCreateProvider(w http.ResponseWriter, r *http.Request, params api.AdminCreateProviderParams) {
	s.idempotent(w, r, params.IdempotencyKey, s.adminCreateProvider)
}

func (s *Server) adminCreateProvider(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w, r, service.ScopeProvidersWrite)
	if !ok {
		return
	}
	var body patch
	if !s.decode(w, r, &body) {
		return
	}
	in, ok := providerInput(body)
	if !ok {
		s.fail(w, r, errBadBody)
		return
	}
	p, err := s.deps.Service.AdminCreateProvider(r.Context(), s.meta(r), a.Actor, in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, toProvider(p))
}

// AdminGetProvider handles GET /v1/admin/providers/{provider_id}.
func (s *Server) AdminGetProvider(w http.ResponseWriter, r *http.Request, providerID api.ProviderId) {
	if _, ok := s.admin(w, r, service.ScopeProvidersRead); !ok {
		return
	}
	p, err := s.deps.Service.AdminGetProvider(r.Context(), providerID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toProvider(p))
}

// AdminUpdateProvider handles PATCH /v1/admin/providers/{provider_id}.
func (s *Server) AdminUpdateProvider(w http.ResponseWriter, r *http.Request, providerID api.ProviderId) {
	a, ok := s.admin(w, r, service.ScopeProvidersWrite)
	if !ok {
		return
	}
	var body patch
	if !s.decode(w, r, &body) {
		return
	}
	in, ok := providerInput(body)
	if !ok {
		s.fail(w, r, errBadBody)
		return
	}
	p, err := s.deps.Service.AdminUpdateProvider(r.Context(), s.meta(r), a.Actor, providerID, in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toProvider(p))
}

// AdminDeleteProvider handles DELETE /v1/admin/providers/{provider_id}.
func (s *Server) AdminDeleteProvider(w http.ResponseWriter, r *http.Request, providerID api.ProviderId) {
	a, ok := s.admin(w, r, service.ScopeProvidersWrite)
	if !ok {
		return
	}
	if err := s.deps.Service.AdminDeleteProvider(r.Context(), s.meta(r), a.Actor, providerID); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// AdminListApiKeys handles GET /v1/admin/api-keys.
func (s *Server) AdminListApiKeys(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.admin(w, r, service.ScopeAPIKeysRead); !ok {
		return
	}
	keys, err := s.deps.Service.AdminListAPIKeys(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := api.ApiKeyList{Data: make([]api.ApiKey, len(keys))}
	for i, k := range keys {
		out.Data[i] = toAPIKey(k)
	}
	writeJSON(w, http.StatusOK, out)
}

// AdminCreateApiKey handles POST /v1/admin/api-keys.
func (s *Server) AdminCreateApiKey(w http.ResponseWriter, r *http.Request, params api.AdminCreateApiKeyParams) {
	s.idempotent(w, r, params.IdempotencyKey, s.adminCreateApiKey)
}

func (s *Server) adminCreateApiKey(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w, r, service.ScopeAPIKeysWrite)
	if !ok {
		return
	}
	var req struct {
		Name      string     `json:"name"`
		Scopes    []string   `json:"scopes"`
		ExpiresAt *time.Time `json:"expires_at"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	// An API key may not mint a key more powerful than itself.
	for _, sc := range req.Scopes {
		if slices.Contains(service.AllScopes, sc) && !a.Can(sc) {
			s.fail(w, r, &service.Error{Status: http.StatusForbidden, Code: "insufficient_scope",
				Detail: "An API key cannot grant a scope it does not hold."})
			return
		}
	}
	key, secret, err := s.deps.Service.AdminCreateAPIKey(r.Context(), s.meta(r), a.Actor, req.Name, req.Scopes, req.ExpiresAt)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, api.ApiKeyCreated{ApiKey: toAPIKey(key), Key: secret})
}

// AdminGetApiKey handles GET /v1/admin/api-keys/{api_key_id}.
func (s *Server) AdminGetApiKey(w http.ResponseWriter, r *http.Request, id api.ApiKeyId) {
	if _, ok := s.admin(w, r, service.ScopeAPIKeysRead); !ok {
		return
	}
	key, err := s.deps.Service.AdminGetAPIKey(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toAPIKey(key))
}

// AdminRevokeApiKey handles DELETE /v1/admin/api-keys/{api_key_id}.
func (s *Server) AdminRevokeApiKey(w http.ResponseWriter, r *http.Request, id api.ApiKeyId) {
	a, ok := s.admin(w, r, service.ScopeAPIKeysWrite)
	if !ok {
		return
	}
	if err := s.deps.Service.AdminRevokeAPIKey(r.Context(), s.meta(r), a.Actor, id); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// AdminRotateSigningKey handles POST /v1/admin/signing-keys/rotate.
func (s *Server) AdminRotateSigningKey(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w, r, service.ScopeSigningKeys)
	if !ok {
		return
	}
	kid, err := s.deps.Service.AdminRotateSigningKey(r.Context(), s.meta(r), a.Actor)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, api.SigningKeyRotation{ActiveKid: kid})
}

// AdminListAuditEvents handles GET /v1/admin/audit-events.
func (s *Server) AdminListAuditEvents(w http.ResponseWriter, r *http.Request, params api.AdminListAuditEventsParams) {
	a, ok := s.admin(w, r, service.ScopeAuditRead)
	if !ok {
		return
	}
	f := service.AuditFilter{
		ActorID: optStr(params.ActorId), TargetID: optStr(params.TargetId), Action: optStr(params.Action),
		Since: params.Since, Until: params.Until, Cursor: optStr(params.Cursor),
		Instance: params.Instance != nil && *params.Instance,
	}
	// Deployment-level events span every project.
	if f.Instance && !a.CanManageProjects() {
		s.fail(w, r, service.ErrForbidden)
		return
	}
	if params.Result != nil {
		f.Result = string(*params.Result)
	}
	if params.Limit != nil {
		f.Limit = *params.Limit
	}
	events, next, err := s.deps.Service.AdminListAuditEvents(r.Context(), f)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := api.AuditEventList{Data: make([]api.AuditEvent, len(events))}
	for i, e := range events {
		out.Data[i] = toAuditEvent(e)
	}
	if next != "" {
		out.NextCursor = &next
	}
	writeJSON(w, http.StatusOK, out)
}
