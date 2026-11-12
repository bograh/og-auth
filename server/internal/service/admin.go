package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/og-auth/og-auth/server/internal/db/dbgen"
	"github.com/og-auth/og-auth/server/internal/secrettoken"
)

// API key scopes (M2M-1).
const (
	ScopeUsersRead      = "users:read"
	ScopeUsersWrite     = "users:write"
	ScopeSessionsRead   = "sessions:read"
	ScopeSessionsWrite  = "sessions:write"
	ScopeAppsRead       = "apps:read"
	ScopeAppsWrite      = "apps:write"
	ScopeProvidersRead  = "providers:read"
	ScopeProvidersWrite = "providers:write"
	ScopeAPIKeysRead    = "api_keys:read" //nolint:gosec // scope names, not credentials
	ScopeAPIKeysWrite   = "api_keys:write"
	ScopeAuditRead      = "audit:read"
	// ScopeAuditStream manages SIEM sinks, which send the audit log out.
	ScopeAuditStream      = "audit:stream"
	ScopeSigningKeys      = "signing_keys:rotate"
	ScopeRevocationsRead  = "revocations:read"
	ScopeOrgsRead         = "orgs:read"
	ScopeOrgsWrite        = "orgs:write"
	ScopeRolesRead        = "roles:read"
	ScopeRolesWrite       = "roles:write"
	ScopeIntrospect       = "tokens:introspect"
	ScopeUsersActions     = "users:actions"
	ScopeUsersImpersonate = "users:impersonate"
	ScopeUsersExport      = "users:export"
	ScopeTemplatesRead    = "templates:read"
	ScopeTemplatesWrite   = "templates:write"
	ScopeOperators        = "operators:write"
)

// AllScopes lists every valid API key scope.
var AllScopes = []string{
	ScopeUsersRead, ScopeUsersWrite, ScopeSessionsRead, ScopeSessionsWrite, ScopeAppsRead, ScopeAppsWrite,
	ScopeProvidersRead, ScopeProvidersWrite, ScopeAPIKeysRead, ScopeAPIKeysWrite, ScopeAuditRead,
	ScopeSigningKeys, ScopeRevocationsRead,
	ScopeOrgsRead, ScopeOrgsWrite, ScopeRolesRead, ScopeRolesWrite, ScopeWebhooksRead, ScopeWebhooksWrite,
	ScopeIntrospect, ScopeUsersActions, ScopeUsersImpersonate, ScopeUsersExport, ScopeTemplatesRead, ScopeTemplatesWrite,
	ScopeOperators, ScopeProjectsManage, ScopeAuditStream,
}

// instanceScopes act on the whole deployment rather than one project: the
// shared signing keys, the operators, and the projects themselves. Only
// keys in the default project may hold them.
var instanceScopes = []string{ScopeSigningKeys, ScopeOperators, ScopeProjectsManage}

const (
	maxMetadataBytes   = 16 << 10
	apiKeyTouchEvery   = time.Minute
	defaultPageSize    = 50
	maxPageSize        = 200
	adminRoleOwner     = "owner"
	statusActive       = "active"
	statusUnverified   = "unverified"
	statusLocked       = "locked"
	statusDisabled     = "disabled"
	providerTypeGoogle = "google"
	providerTypeGitHub = "github"
)

// ErrMFARequired is returned when an operator uses the Admin API from a
// session that was not authenticated with a second factor (SEC-15).
var ErrMFARequired = newError(http.StatusForbidden, "mfa_required", "Set up and sign in with two-step verification to use the admin API.")

// AdminPrincipal is an authenticated Admin API caller.
type AdminPrincipal struct {
	Actor Actor
	// scopes is nil for operators signed in to the dashboard, who may do
	// everything; API keys are limited to their scopes.
	scopes []string
	apiKey bool
	role   string
	// project is an API key's own project. Operators act in any project,
	// unless restricted to projects (GAP-020).
	project    uuid.UUID
	restricted bool
	projects   []uuid.UUID
	// Workspace members (SaaS mode) are restricted to their workspaces'
	// projects, with scopes from their role in the workspace that owns the
	// project the request acts in. role stays empty for them, so no check
	// for an operator role can ever match one.
	workspaces       map[uuid.UUID]string    // workspace -> role
	projectWorkspace map[uuid.UUID]uuid.UUID // project -> workspace
	workspace        uuid.UUID               // of the current project
	workspaceRole    string
	suspended        map[uuid.UUID]bool // workspaces the platform suspended
}

// Restricted reports whether the caller is an operator limited to some
// projects. Such operators have no deployment-level powers.
func (a *AdminPrincipal) Restricted() bool { return a.restricted }

// mayEnter reports whether a restricted operator may act in project.
func (a *AdminPrincipal) mayEnter(project uuid.UUID) bool {
	return !a.restricted || slices.Contains(a.projects, project)
}

// Can reports whether the caller holds scope.
func (a *AdminPrincipal) Can(scope string) bool { return slices.Contains(a.scopes, scope) }

// AuthenticateAdmin accepts an API key or the access token of an operator
// whose session used MFA.
func (s *Service) AuthenticateAdmin(ctx context.Context, bearer string) (*AdminPrincipal, error) {
	if secrettoken.IsAPIKey(bearer) {
		prefix, hash, ok := secrettoken.ParseAPIKey(bearer)
		if !ok {
			return nil, ErrUnauthenticated
		}
		key, err := s.q.GetApiKeyByPrefix(ctx, prefix)
		if notFound(err) {
			return nil, ErrUnauthenticated
		} else if err != nil {
			return nil, fmt.Errorf("service: load api key: %w", err)
		}
		now := s.now()
		if !secrettoken.Equal(key.KeyHash, hash) || key.RevokedAt != nil || (key.ExpiresAt != nil && !now.Before(*key.ExpiresAt)) {
			return nil, ErrUnauthenticated
		}
		// M2M-3: last-used tracking, throttled to keep the hot path read-only.
		if key.LastUsedAt == nil || now.Sub(*key.LastUsedAt) >= apiKeyTouchEvery {
			if err := s.q.TouchApiKey(ctx, dbgen.TouchApiKeyParams{ID: key.ID, Now: &now}); err != nil {
				s.Logger.WarnContext(ctx, "api key last-used update failed", "err", err)
			}
		}
		scopes := key.Scopes
		if key.ProjectID != DefaultProjectID {
			// Defence in depth: never honour instance scopes elsewhere.
			scopes = slices.DeleteFunc(slices.Clone(scopes), func(sc string) bool { return slices.Contains(instanceScopes, sc) })
		}
		return &AdminPrincipal{Actor: Actor{Type: "api_key", ID: key.ID.String()}, scopes: scopes, apiKey: true, project: key.ProjectID}, nil
	}

	p, err := s.Authenticate(ctx, bearer)
	if err != nil {
		return nil, err
	}
	// Operators are users of the default project; an admin_role anywhere
	// else grants nothing. Without one, workspace members (SaaS) still get
	// in, to their own workspaces' projects.
	if p.User.ProjectID != DefaultProjectID {
		return nil, ErrForbidden
	}
	if p.User.AdminRole == nil {
		return s.authenticateWorkspaceMember(ctx, p)
	}
	if !p.HasMFA() {
		return nil, ErrMFARequired
	}
	scopes := OperatorScopes(*p.User.AdminRole)
	if scopes == nil {
		return nil, ErrForbidden
	}
	// Operators acting through an impersonation session are not operators,
	// and a token held by a third-party relying party is not theirs to use.
	if p.Session.ImpersonatorID != nil || p.Session.Scopes != nil {
		return nil, ErrForbidden
	}
	out := &AdminPrincipal{Actor: Actor{Type: "admin", ID: p.User.ID.String()}, scopes: scopes, role: *p.User.AdminRole}
	if p.User.OperatorRestricted {
		if out.projects, err = s.q.ListOperatorProjects(ctx, p.User.ID); err != nil {
			return nil, fmt.Errorf("service: load operator projects: %w", err)
		}
		out.restricted = true
		// Deployment-level powers would let them lift their own limit.
		out.scopes = slices.DeleteFunc(out.scopes, func(sc string) bool {
			return slices.Contains(instanceScopes, sc) || strings.HasPrefix(sc, "operators:")
		})
	}
	return out, nil
}

type cursor struct {
	T  time.Time `json:"t"`
	ID uuid.UUID `json:"id"`
}

func encodeCursor(t time.Time, id uuid.UUID) string {
	raw, _ := json.Marshal(cursor{T: t, ID: id})
	return base64.RawURLEncoding.EncodeToString(raw)
}

var errBadCursor = newError(http.StatusBadRequest, "invalid_cursor", "The cursor is not valid. Start again from the first page.")

func decodeCursor(raw string) (*cursor, error) {
	if raw == "" {
		return nil, nil //nolint:nilnil // no cursor is a valid, distinct outcome
	}
	data, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return nil, errBadCursor
	}
	var c cursor
	if json.Unmarshal(data, &c) != nil || c.T.IsZero() {
		return nil, errBadCursor
	}
	return &c, nil
}

func pageSize(n int) int32 {
	if n <= 0 {
		return defaultPageSize
	}
	return int32(min(n, maxPageSize))
}

// UserFilter selects users for the admin list (USR-3).
type UserFilter struct {
	Query         string
	Status        string
	Provider      string
	CreatedAfter  *time.Time
	CreatedBefore *time.Time
	Limit         int
	Cursor        string
}

// AdminListUsers returns a page of users, newest first, and the cursor for
// the next page ("" on the last page).
func (s *Service) AdminListUsers(ctx context.Context, f UserFilter) ([]dbgen.User, string, error) {
	cur, err := decodeCursor(f.Cursor)
	if err != nil {
		return nil, "", err
	}
	limit := pageSize(f.Limit)
	params := dbgen.ListUsersParams{ProjectID: mustProject(ctx),
		Status: strPtr(f.Status), Provider: strPtr(f.Provider),
		CreatedAfter: f.CreatedAfter, CreatedBefore: f.CreatedBefore, Lim: limit + 1,
	}
	if q := strings.TrimSpace(f.Query); q != "" {
		if id, err := uuid.Parse(q); err == nil {
			params.ExactID = &id
		} else {
			// Prefix match; LIKE wildcards in the input are taken literally.
			prefix := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(strings.ToLower(q))
			params.EmailPrefix = &prefix
		}
	}
	if cur != nil {
		params.CursorCreatedAt, params.CursorID = &cur.T, &cur.ID
	}
	users, err := s.q.ListUsers(ctx, params)
	if err != nil {
		return nil, "", fmt.Errorf("service: list users: %w", err)
	}
	next := ""
	if len(users) > int(limit) {
		users = users[:limit]
		last := users[len(users)-1]
		next = encodeCursor(last.CreatedAt, last.ID)
	}
	return users, next, nil
}

// UserDetail is a user with their linked identities.
type UserDetail struct {
	User       dbgen.User
	Identities []dbgen.Identity
	MFAEnabled bool
}

// AdminGetUser loads one user, including soft-deleted ones.
func (s *Service) AdminGetUser(ctx context.Context, id uuid.UUID) (*UserDetail, error) {
	user, err := s.q.GetUser(ctx, dbgen.GetUserParams{ID: id, ProjectID: mustProject(ctx)})
	if notFound(err) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, fmt.Errorf("service: load user: %w", err)
	}
	return s.userDetail(ctx, user)
}

func (s *Service) userDetail(ctx context.Context, user dbgen.User) (*UserDetail, error) {
	identities, err := s.q.ListIdentitiesByUser(ctx, user.ID)
	if err != nil {
		return nil, fmt.Errorf("service: list identities: %w", err)
	}
	mfa, err := s.MFAEnabled(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	return &UserDetail{User: user, Identities: identities, MFAEnabled: mfa}, nil
}

// AdminUserInput creates or updates a user through the Admin API. Nil
// fields are left unchanged on update.
type AdminUserInput struct {
	Email           *string
	Password        *string
	EmailVerified   *bool
	Status          *string
	Phone           **string
	DisplayName     **string
	AvatarURL       **string
	Locale          **string
	PublicMetadata  json.RawMessage
	PrivateMetadata json.RawMessage
	ServerMetadata  json.RawMessage
}

func checkMetadata(field string, raw json.RawMessage) *Error {
	if raw == nil {
		return nil
	}
	var obj map[string]any
	if len(raw) > maxMetadataBytes || json.Unmarshal(raw, &obj) != nil || obj == nil {
		return validationError(FieldError{Field: field, Message: "Must be a JSON object of at most 16 KB."})
	}
	return nil
}

func (in AdminUserInput) validate() *Error {
	for field, raw := range map[string]json.RawMessage{
		"public_metadata": in.PublicMetadata, "private_metadata": in.PrivateMetadata, "server_metadata": in.ServerMetadata,
	} {
		if verr := checkMetadata(field, raw); verr != nil {
			return verr
		}
	}
	return nil
}

func orEmptyObject(raw json.RawMessage) []byte {
	if raw == nil {
		return []byte("{}")
	}
	return raw
}

func deref(p **string) *string {
	if p == nil {
		return nil
	}
	return *p
}

var errEmailTaken = newError(http.StatusConflict, "email_taken", "A user with this email address already exists.")

// AdminCreateUser creates a user (USR-1). Unlike public sign-up it reports
// a duplicate address, because the caller is a trusted operator.
func (s *Service) AdminCreateUser(ctx context.Context, meta RequestMeta, actor Actor, in AdminUserInput) (*UserDetail, error) {
	if in.Email == nil {
		return nil, validationError(FieldError{Field: "email", Message: "Email is required."})
	}
	email, ok := normalizeEmail(*in.Email)
	if !ok {
		return nil, validationError(FieldError{Field: "email", Message: "Enter a valid email address."})
	}
	if verr := in.validate(); verr != nil {
		return nil, verr
	}
	var hash string
	if in.Password != nil {
		if verr := s.checkNewPassword(ctx, "password", *in.Password); verr != nil {
			return nil, verr
		}
		var err error
		if hash, err = s.Hasher.Hash(ctx, *in.Password); err != nil {
			return nil, err
		}
	}
	now := s.now()
	params := dbgen.CreateUserParams{ProjectID: mustProject(ctx),
		ID: newID(), Email: email, Status: statusUnverified, Now: now,
		Phone: deref(in.Phone), DisplayName: deref(in.DisplayName), AvatarUrl: deref(in.AvatarURL), Locale: deref(in.Locale),
		PublicMetadata: orEmptyObject(in.PublicMetadata), PrivateMetadata: orEmptyObject(in.PrivateMetadata), ServerMetadata: orEmptyObject(in.ServerMetadata),
	}
	if in.EmailVerified != nil && *in.EmailVerified {
		params.Status, params.EmailVerifiedAt = statusActive, &now
	}

	var user dbgen.User
	err := s.inTx(ctx, func(t *txScope) error {
		var err error
		if user, err = s.createUser(ctx, t.q, params); err != nil {
			return err
		}
		if hash != "" {
			if _, err := t.q.CreateIdentity(ctx, dbgen.CreateIdentityParams{ProjectID: mustProject(ctx),
				ID: newID(), UserID: user.ID, Provider: providerPassword, ProviderSubject: user.ID.String(),
				ProviderEmail: &email, RawProfile: []byte("{}"), Now: now,
			}); err != nil {
				return fmt.Errorf("service: create identity: %w", err)
			}
			if err := s.storePassword(ctx, t.q, user.ID, hash); err != nil {
				return err
			}
		}
		t.emit(ctx, EventUserCreated, userPayload(user))
		t.onCommit(func(ctx context.Context) {
			s.audit(ctx, meta, auditEntry{Actor: actor, Action: "user.created", TargetType: "user", TargetID: user.ID.String(),
				Details: map[string]any{"method": "admin"}})
		})
		return nil
	})
	if isUniqueViolation(err) {
		return nil, errEmailTaken
	} else if err != nil {
		return nil, fmt.Errorf("service: create user: %w", err)
	}
	return s.userDetail(ctx, user)
}

// AdminUpdateUser changes a user (USR-1, USR-4). Disabling or locking the
// account, or changing its email, revokes every session (REV-3).
func (s *Service) AdminUpdateUser(ctx context.Context, meta RequestMeta, actor Actor, id uuid.UUID, in AdminUserInput) (*UserDetail, error) {
	if verr := in.validate(); verr != nil {
		return nil, verr
	}
	if in.Status != nil && !slices.Contains([]string{statusActive, statusLocked, statusDisabled}, *in.Status) {
		return nil, validationError(FieldError{Field: "status", Message: "Must be active, locked or disabled."})
	}
	var user dbgen.User
	err := s.inTx(ctx, func(t *txScope) error {
		current, err := t.q.GetUserForUpdate(ctx, dbgen.GetUserForUpdateParams{ID: id, ProjectID: mustProject(ctx)})
		if notFound(err) || (err == nil && current.DeletedAt != nil) {
			return ErrNotFound
		} else if err != nil {
			return fmt.Errorf("service: load user: %w", err)
		}
		now := s.now()
		p := dbgen.UpdateUserParams{ProjectID: mustProject(ctx), ID: id, Now: now, Email: current.Email, Status: current.Status,
			PublicMetadata: current.PublicMetadata, PrivateMetadata: current.PrivateMetadata, ServerMetadata: current.ServerMetadata}
		revoke := false

		if in.Email != nil {
			email, ok := normalizeEmail(*in.Email)
			if !ok {
				return validationError(FieldError{Field: "email", Message: "Enter a valid email address."})
			}
			if !sameEmail(email, current.Email) {
				// A new address is unverified unless the operator says otherwise.
				p.SetEmail, p.Email, p.SetEmailVerifiedAt, p.EmailVerifiedAt = true, email, true, nil
				revoke = true
			}
		}
		if in.EmailVerified != nil {
			p.SetEmailVerifiedAt, p.EmailVerifiedAt = true, nil
			if *in.EmailVerified {
				p.EmailVerifiedAt = &now
				if current.EmailVerifiedAt != nil && !p.SetEmail {
					p.EmailVerifiedAt = current.EmailVerifiedAt
				}
			}
		}
		// Status follows verification unless set explicitly.
		status := current.Status
		if p.SetEmailVerifiedAt && (status == statusActive || status == statusUnverified) {
			status = statusUnverified
			if p.EmailVerifiedAt != nil {
				status = statusActive
			}
		}
		if in.Status != nil {
			status = *in.Status
			if status == statusActive && ((p.SetEmailVerifiedAt && p.EmailVerifiedAt == nil) || (!p.SetEmailVerifiedAt && current.EmailVerifiedAt == nil)) {
				status = statusUnverified
			}
		}
		if status != current.Status {
			p.SetStatus, p.Status = true, status
			revoke = revoke || status == statusDisabled || status == statusLocked
		}

		set := func(src **string, flag *bool, dst **string) {
			if src != nil {
				*flag, *dst = true, *src
			}
		}
		set(in.Phone, &p.SetPhone, &p.Phone)
		set(in.DisplayName, &p.SetDisplayName, &p.DisplayName)
		set(in.AvatarURL, &p.SetAvatarUrl, &p.AvatarUrl)
		set(in.Locale, &p.SetLocale, &p.Locale)
		if in.PublicMetadata != nil {
			p.SetPublicMetadata, p.PublicMetadata = true, in.PublicMetadata
		}
		if in.PrivateMetadata != nil {
			p.SetPrivateMetadata, p.PrivateMetadata = true, in.PrivateMetadata
		}
		if in.ServerMetadata != nil {
			p.SetServerMetadata, p.ServerMetadata = true, in.ServerMetadata
		}

		if user, err = t.q.UpdateUser(ctx, p); err != nil {
			return err
		}
		t.emit(ctx, EventUserUpdated, userPayload(user))
		if p.SetStatus && (status == statusLocked || status == statusDisabled) {
			t.emit(ctx, EventUserLocked, map[string]any{"user_id": id, "status": status, "by": "admin"})
		}
		t.onCommit(func(ctx context.Context) {
			details := map[string]any{}
			if p.SetStatus {
				details["status"] = status
			}
			if p.SetEmail {
				details["email_changed"] = true
			}
			s.audit(ctx, meta, auditEntry{Actor: actor, Action: "user.updated", TargetType: "user", TargetID: id.String(), Details: details})
		})
		if revoke {
			return s.revokeUserSessionsTx(ctx, t, meta, id, nil, ReasonAdmin, actor)
		}
		return nil
	})
	if isUniqueViolation(err) {
		return nil, errEmailTaken
	} else if err != nil {
		return nil, err
	}
	return s.userDetail(ctx, user)
}

// AdminDeleteUser soft-deletes a user, or erases them when hard is set.
func (s *Service) AdminDeleteUser(ctx context.Context, meta RequestMeta, actor Actor, id uuid.UUID, hard bool) error {
	return s.inTx(ctx, func(t *txScope) error {
		user, err := t.q.GetUserForUpdate(ctx, dbgen.GetUserForUpdateParams{ID: id, ProjectID: mustProject(ctx)})
		if notFound(err) || (err == nil && user.DeletedAt != nil && !hard) {
			return ErrNotFound
		} else if err != nil {
			return fmt.Errorf("service: load user: %w", err)
		}
		return s.deleteUserTx(ctx, t, meta, id, hard, actor)
	})
}

// AdminListUserSessions lists a user's sessions (SES-7).
func (s *Service) AdminListUserSessions(ctx context.Context, userID uuid.UUID, includeRevoked bool) ([]dbgen.Session, error) {
	if _, err := s.q.GetUser(ctx, dbgen.GetUserParams{ID: userID, ProjectID: mustProject(ctx)}); notFound(err) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, fmt.Errorf("service: load user: %w", err)
	}
	if !includeRevoked {
		return s.ListSessions(ctx, userID)
	}
	sessions, err := s.q.ListSessionsByUser(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("service: list sessions: %w", err)
	}
	return sessions, nil
}

// AdminRevokeUserSessions revokes every session of a user (REV-2).
func (s *Service) AdminRevokeUserSessions(ctx context.Context, meta RequestMeta, actor Actor, userID uuid.UUID) error {
	return s.inTx(ctx, func(t *txScope) error {
		if _, err := t.q.GetUserForUpdate(ctx, dbgen.GetUserForUpdateParams{ID: userID, ProjectID: mustProject(ctx)}); notFound(err) {
			return ErrNotFound
		} else if err != nil {
			return fmt.Errorf("service: load user: %w", err)
		}
		return s.revokeUserSessionsTx(ctx, t, meta, userID, nil, ReasonAdmin, actor)
	})
}

// AdminRevokeSession revokes one session (REV-1).
func (s *Service) AdminRevokeSession(ctx context.Context, meta RequestMeta, actor Actor, sid uuid.UUID) error {
	return s.inTx(ctx, func(t *txScope) error {
		return s.revokeSessionTx(ctx, t, meta, sid, ReasonAdmin, actor)
	})
}

// AppInput creates or updates an app. Nil fields are left unchanged on update.
type AppInput struct {
	Name           *string
	Type           *string
	RedirectURIs   []string
	AllowedOrigins []string
	TokenSettings  json.RawMessage
	AppURL         **string
	// MaxSessions limits live sessions per user (SES-10); a nil inner
	// pointer removes the limit.
	MaxSessions        **int32
	SessionLimitPolicy *string
	// MFAPolicy is optional or required (AUTH-11).
	MFAPolicy *string
	// Audience and AllowedScopes configure a machine client's tokens
	// (M2M-2). A nil inner Audience pointer clears it.
	Audience      **string
	AllowedScopes []string
}

func localHost(h string) bool {
	return h == "localhost" || h == "127.0.0.1" || h == "::1" || strings.HasSuffix(h, ".localhost")
}

// checkURL validates an absolute URL an app may redirect or link to. https
// is required except for loopback hosts and, outside production, any host.
func (s *Service) checkURL(field, raw string, allowCustomScheme bool) *Error {
	bad := func(msg string) *Error { return validationError(FieldError{Field: field, Message: msg}) }
	if strings.Contains(raw, "*") {
		return bad("Wildcards are not allowed; list each URL exactly.") // SEC-9
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Fragment != "" || u.User != nil || len(raw) > 2048 {
		return bad("Must be an absolute URL without credentials or a fragment.")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if u.Host == "" {
			return bad("Must include a host.")
		}
		if s.Config.IsProduction() && !localHost(u.Hostname()) {
			return bad("Must use https (http is only allowed for localhost).")
		}
	case "javascript", "data", "file", "vbscript":
		return bad("That URL scheme is not allowed.")
	default:
		if !allowCustomScheme {
			return bad("Must be an http(s) URL.")
		}
		return nil // custom scheme for a native app, e.g. com.example.app:/callback
	}
	if u.Host == "" {
		return bad("Must include a host.")
	}
	return nil
}

func (s *Service) checkOrigin(raw string) *Error {
	if verr := s.checkURL("allowed_origins", raw, false); verr != nil {
		return verr
	}
	u, _ := url.Parse(raw)
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || strings.HasSuffix(raw, "/") {
		return validationError(FieldError{Field: "allowed_origins", Message: "An origin is scheme, host and optional port only, e.g. https://app.example.com."})
	}
	return nil
}

func (s *Service) validateApp(in AppInput, appType string) *Error {
	if in.Name != nil && (strings.TrimSpace(*in.Name) == "" || len(*in.Name) > 100) {
		return validationError(FieldError{Field: "name", Message: "Name must be 1–100 characters."})
	}
	if len(in.RedirectURIs) > 50 || len(in.AllowedOrigins) > 50 {
		return validationError(FieldError{Field: "redirect_uris", Message: "At most 50 entries are allowed."})
	}
	for _, uri := range in.RedirectURIs {
		// Native apps and third-party relying parties may use custom schemes.
		if verr := s.checkURL("redirect_uris", uri, appType == "native" || appType == appTypeOIDC); verr != nil {
			return verr
		}
	}
	for _, origin := range in.AllowedOrigins {
		if verr := s.checkOrigin(origin); verr != nil {
			return verr
		}
	}
	if in.AppURL != nil && *in.AppURL != nil && **in.AppURL != "" {
		if verr := s.checkURL("app_url", **in.AppURL, appType == "native"); verr != nil {
			return verr
		}
	}
	if in.MaxSessions != nil && *in.MaxSessions != nil && (**in.MaxSessions < 1 || **in.MaxSessions > 1000) {
		return validationError(FieldError{Field: "max_sessions", Message: "Must be between 1 and 1000, or null for no limit."})
	}
	if in.SessionLimitPolicy != nil && *in.SessionLimitPolicy != "evict_oldest" && *in.SessionLimitPolicy != "deny" {
		return validationError(FieldError{Field: "session_limit_policy", Message: "Must be evict_oldest or deny."})
	}
	if in.MFAPolicy != nil && *in.MFAPolicy != MFAPolicyOptional && *in.MFAPolicy != MFAPolicyRequired {
		return validationError(FieldError{Field: "mfa_policy", Message: "Must be optional or required."})
	}
	if (in.Audience != nil || in.AllowedScopes != nil) && appType != appTypeM2M {
		return validationError(FieldError{Field: "audience", Message: "Only machine apps (type m2m) have an audience and scopes."})
	}
	if in.Audience != nil && *in.Audience != nil {
		if a := strings.TrimSpace(**in.Audience); a == "" || len(a) > 2048 || a != **in.Audience {
			return validationError(FieldError{Field: "audience", Message: "The audience is 1–2048 characters, with no surrounding spaces."})
		}
	}
	if len(in.AllowedScopes) > 50 {
		return validationError(FieldError{Field: "allowed_scopes", Message: "At most 50 scopes are allowed."})
	}
	for _, sc := range in.AllowedScopes {
		if !keyPattern.MatchString(sc) {
			return validationError(FieldError{Field: "allowed_scopes", Message: "Scopes are 1–64 of a-z, 0-9 and _.:-, e.g. invoices:read."})
		}
	}
	if in.TokenSettings != nil {
		var ts map[string]int
		if json.Unmarshal(in.TokenSettings, &ts) != nil {
			return validationError(FieldError{Field: "token_settings", Message: "Must be an object of lifetimes in seconds."})
		}
		limits := map[string][2]int{"access_ttl": {60, 3600}, "refresh_ttl": {300, 31536000}, "session_absolute_ttl": {300, 63072000}, "session_idle_ttl": {300, 31536000}}
		for k, v := range ts {
			lim, known := limits[k]
			if !known || v < lim[0] || v > lim[1] {
				return validationError(FieldError{Field: "token_settings." + k, Message: "Unknown setting or value out of range."})
			}
		}
	}
	return nil
}

// AdminCreateApp registers an app (DASH-4).
func (s *Service) AdminCreateApp(ctx context.Context, meta RequestMeta, actor Actor, in AppInput) (dbgen.App, error) {
	if in.Name == nil || in.Type == nil || !slices.Contains([]string{"spa", "web", "native", "m2m", appTypeOIDC}, *in.Type) {
		return dbgen.App{}, validationError(FieldError{Field: "type", Message: "Name and a type of spa, web, native, m2m or oidc are required."})
	}
	if *in.Type == appTypeOIDC && len(in.RedirectURIs) == 0 {
		return dbgen.App{}, validationError(FieldError{Field: "redirect_uris", Message: "A relying party needs at least one redirect URI."})
	}
	if verr := s.validateApp(in, *in.Type); verr != nil {
		return dbgen.App{}, verr
	}
	app, err := s.q.CreateApp(ctx, dbgen.CreateAppParams{ProjectID: mustProject(ctx),
		ID: newID(), Name: strings.TrimSpace(*in.Name), Type: *in.Type,
		RedirectUris: emptyIfNil(in.RedirectURIs), AllowedOrigins: emptyIfNil(in.AllowedOrigins),
		TokenSettings: orEmptyObject(in.TokenSettings), AppUrl: deref(in.AppURL), Now: s.now(),
		MaxSessions: derefInt(in.MaxSessions), SessionLimitPolicy: in.SessionLimitPolicy, MfaPolicy: in.MFAPolicy,
		Audience: deref(in.Audience), AllowedScopes: emptyIfNil(uniqueSorted(in.AllowedScopes)),
	})
	if err != nil {
		return dbgen.App{}, fmt.Errorf("service: create app: %w", err)
	}
	s.audit(ctx, meta, auditEntry{Actor: actor, Action: "app.created", TargetType: "app", TargetID: app.ID.String()})
	return app, nil
}

func uniqueSorted(s []string) []string {
	if s == nil {
		return nil
	}
	return slices.Compact(slices.Sorted(slices.Values(s)))
}

func emptyIfNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// AdminGetApp loads an app.
func (s *Service) AdminGetApp(ctx context.Context, id uuid.UUID) (dbgen.App, error) {
	app, err := s.q.GetProjectApp(ctx, dbgen.GetProjectAppParams{ID: id, ProjectID: mustProject(ctx)})
	if notFound(err) {
		return dbgen.App{}, ErrNotFound
	} else if err != nil {
		return dbgen.App{}, fmt.Errorf("service: load app: %w", err)
	}
	return app, nil
}

// AdminListApps lists every app.
func (s *Service) AdminListApps(ctx context.Context) ([]dbgen.App, error) {
	apps, err := s.q.ListApps(ctx, mustProject(ctx))
	if err != nil {
		return nil, fmt.Errorf("service: list apps: %w", err)
	}
	return apps, nil
}

// AdminUpdateApp changes an app's configuration.
func (s *Service) AdminUpdateApp(ctx context.Context, meta RequestMeta, actor Actor, id uuid.UUID, in AppInput) (dbgen.App, error) {
	current, err := s.AdminGetApp(ctx, id)
	if err != nil {
		return dbgen.App{}, err
	}
	if verr := s.validateApp(in, current.Type); verr != nil {
		return dbgen.App{}, verr
	}
	p := dbgen.UpdateAppParams{ProjectID: mustProject(ctx), ID: id, Now: s.now(), RedirectUris: in.RedirectURIs, AllowedOrigins: in.AllowedOrigins, TokenSettings: in.TokenSettings}
	if in.Name != nil {
		name := strings.TrimSpace(*in.Name)
		p.Name = &name
	}
	if in.AppURL != nil {
		p.SetAppUrl, p.AppUrl = true, *in.AppURL
	}
	if in.MaxSessions != nil {
		p.SetMaxSessions, p.MaxSessions = true, *in.MaxSessions
	}
	p.SessionLimitPolicy = in.SessionLimitPolicy
	p.MfaPolicy = in.MFAPolicy
	if in.Audience != nil {
		p.SetAudience, p.Audience = true, *in.Audience
	}
	if in.AllowedScopes != nil {
		p.AllowedScopes = uniqueSorted(in.AllowedScopes)
	}
	defer s.forgetApps()
	app, err := s.q.UpdateApp(ctx, p)
	if err != nil {
		return dbgen.App{}, fmt.Errorf("service: update app: %w", err)
	}
	s.audit(ctx, meta, auditEntry{Actor: actor, Action: "app.updated", TargetType: "app", TargetID: id.String()})
	if in.MFAPolicy != nil && *in.MFAPolicy == MFAPolicyRequired {
		s.enforceMFAPolicies(ctx, meta, actor, nil)
	}
	return app, nil
}

// AdminDeleteApp deletes an app after revoking its sessions.
func (s *Service) AdminDeleteApp(ctx context.Context, meta RequestMeta, actor Actor, id uuid.UUID) error {
	if id == DashboardAppID {
		return newError(http.StatusConflict, "builtin_app", "The built-in dashboard app cannot be deleted.")
	}
	return s.inTx(ctx, func(t *txScope) error {
		now := s.now()
		reason := ReasonAdmin
		ids, err := t.q.RevokeAppSessions(ctx, dbgen.RevokeAppSessionsParams{ProjectID: mustProject(ctx), AppID: id, Now: &now, Reason: &reason})
		if err != nil {
			return fmt.Errorf("service: revoke app sessions: %w", err)
		}
		t.onFinish(func(context.Context) { s.forgetApps() })
		n, err := t.q.DeleteApp(ctx, dbgen.DeleteAppParams{ID: id, ProjectID: mustProject(ctx)})
		if err != nil {
			return fmt.Errorf("service: delete app: %w", err)
		}
		if n == 0 {
			return ErrNotFound
		}
		for _, sid := range ids {
			t.emit(ctx, EventSessionRevoked, map[string]any{"session_id": sid, "app_id": id, "reason": reason})
		}
		t.onCommit(func(ctx context.Context) {
			for _, sid := range ids {
				s.publishSessionRevoked(ctx, sid, now, reason)
			}
			s.audit(ctx, meta, auditEntry{Actor: actor, Action: "app.deleted", TargetType: "app", TargetID: id.String(),
				Details: map[string]any{"sessions_revoked": len(ids)}})
		})
		return nil
	})
}

// ProviderInput configures a social login provider.
type ProviderInput struct {
	Type         *string
	ClientID     *string
	ClientSecret *string
	Scopes       []string
	Enabled      *bool
	// Generic OIDC.
	Slug, Name, Issuer *string
	// Microsoft (Tenant) and Apple (TeamID, KeyID).
	Tenant, TeamID, KeyID *string
}

var (
	providerTypes = []string{providerTypeGoogle, providerTypeGitHub, providerTypeMicrosoft, providerTypeApple, providerTypeOIDC}
	slugRE        = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,39}$`)
	appleIDRE     = regexp.MustCompile(`^[A-Z0-9]{10}$`)
	msTenantRE    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,63}$`)
)

// checkProvider validates the fields a provider type needs and returns its
// settings. current is nil on create.
func (s *Service) checkProvider(typ string, in ProviderInput, current *dbgen.OauthProvider) ([]byte, *Error) {
	var set providerSettings
	if current != nil {
		_ = json.Unmarshal(current.Settings, &set)
	}
	generic := in.Slug != nil || in.Name != nil || in.Issuer != nil
	if generic && typ != providerTypeOIDC {
		return nil, validationError(FieldError{Field: "issuer", Message: "slug, name and issuer are for generic OIDC providers (type oidc)."})
	}
	if in.Tenant != nil && typ != providerTypeMicrosoft {
		return nil, validationError(FieldError{Field: "tenant", Message: "Only Microsoft has a tenant."})
	}
	if (in.TeamID != nil || in.KeyID != nil) && typ != providerTypeApple {
		return nil, validationError(FieldError{Field: "team_id", Message: "Only Apple has a team ID and key ID."})
	}
	switch typ {
	case providerTypeOIDC:
		if current == nil && (in.Slug == nil || in.Name == nil || in.Issuer == nil) {
			return nil, validationError(FieldError{Field: "issuer", Message: "A generic OIDC provider needs a slug, a name and an issuer."})
		}
		if in.Slug != nil && (!slugRE.MatchString(*in.Slug) || slices.Contains(providerTypes, *in.Slug)) {
			return nil, validationError(FieldError{Field: "slug", Message: "2–40 lower-case letters, digits and hyphens, and not a built-in provider's name."})
		}
		if in.Name != nil && (strings.TrimSpace(*in.Name) == "" || len(*in.Name) > 100) {
			return nil, validationError(FieldError{Field: "name", Message: "Name must be 1–100 characters."})
		}
		if in.Issuer != nil {
			u, err := url.Parse(*in.Issuer)
			if err != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || !s.ssoURLSchemeAllowed(u) {
				return nil, validationError(FieldError{Field: "issuer", Message: "The issuer is an https URL, e.g. https://id.example.com/realms/main."})
			}
		}
	case providerTypeMicrosoft:
		if in.Tenant != nil {
			if !msTenantRE.MatchString(*in.Tenant) {
				return nil, validationError(FieldError{Field: "tenant", Message: "A tenant ID or domain, or common, organizations or consumers."})
			}
			set.Tenant = *in.Tenant
		}
	case providerTypeApple:
		if in.TeamID != nil {
			set.TeamID = *in.TeamID
		}
		if in.KeyID != nil {
			set.KeyID = *in.KeyID
		}
		if !appleIDRE.MatchString(set.TeamID) || !appleIDRE.MatchString(set.KeyID) {
			return nil, validationError(FieldError{Field: "team_id", Message: "Apple needs your 10-character team ID and key ID."})
		}
		if in.ClientSecret != nil {
			if _, err := parseAppleKey(*in.ClientSecret); err != nil {
				return nil, validationError(FieldError{Field: "client_secret", Message: "For Apple, paste the .p8 private key (PEM) of your Sign in with Apple key."})
			}
		}
	}
	raw, _ := json.Marshal(set)
	return raw, nil
}

func providerAAD(id uuid.UUID) []byte { return []byte("oauth_providers:" + id.String()) }

// AdminCreateProvider stores a provider with its client secret encrypted
// (SEC-12).
func (s *Service) AdminCreateProvider(ctx context.Context, meta RequestMeta, actor Actor, in ProviderInput) (dbgen.OauthProvider, error) {
	if in.Type == nil || !slices.Contains(providerTypes, *in.Type) {
		return dbgen.OauthProvider{}, validationError(FieldError{Field: "type", Message: "Must be google, github, microsoft, apple or oidc."})
	}
	if in.ClientID == nil || strings.TrimSpace(*in.ClientID) == "" || in.ClientSecret == nil || *in.ClientSecret == "" {
		return dbgen.OauthProvider{}, validationError(FieldError{Field: "client_id", Message: "Client ID and client secret are required."})
	}
	settings, verr := s.checkProvider(*in.Type, in, nil)
	if verr != nil {
		return dbgen.OauthProvider{}, verr
	}
	id := newID()
	sealed, err := s.Sealer.Seal(ctx, []byte(*in.ClientSecret), providerAAD(id))
	if err != nil {
		return dbgen.OauthProvider{}, err
	}
	var name *string
	if in.Name != nil {
		n := strings.TrimSpace(*in.Name)
		name = &n
	}
	provider, err := s.q.CreateOAuthProvider(ctx, dbgen.CreateOAuthProviderParams{ProjectID: mustProject(ctx),
		ID: id, Type: *in.Type, ClientID: strings.TrimSpace(*in.ClientID), ClientSecretEncrypted: sealed,
		Scopes: emptyIfNil(in.Scopes), Enabled: in.Enabled != nil && *in.Enabled, Now: s.now(),
		Slug: in.Slug, Name: name, Issuer: in.Issuer, Settings: settings,
	})
	if isUniqueViolation(err) {
		return dbgen.OauthProvider{}, newError(http.StatusConflict, "provider_exists", "This provider is already configured. Update it instead.")
	} else if err != nil {
		return dbgen.OauthProvider{}, fmt.Errorf("service: create provider: %w", err)
	}
	s.audit(ctx, meta, auditEntry{Actor: actor, Action: "provider.created", TargetType: "provider", TargetID: id.String(),
		Details: map[string]any{"type": provider.Type}})
	return provider, nil
}

// AdminGetProvider loads a provider.
func (s *Service) AdminGetProvider(ctx context.Context, id uuid.UUID) (dbgen.OauthProvider, error) {
	p, err := s.q.GetOAuthProvider(ctx, dbgen.GetOAuthProviderParams{ID: id, ProjectID: mustProject(ctx)})
	if notFound(err) {
		return dbgen.OauthProvider{}, ErrNotFound
	} else if err != nil {
		return dbgen.OauthProvider{}, fmt.Errorf("service: load provider: %w", err)
	}
	return p, nil
}

// AdminListProviders lists configured providers.
func (s *Service) AdminListProviders(ctx context.Context) ([]dbgen.OauthProvider, error) {
	ps, err := s.q.ListOAuthProviders(ctx, mustProject(ctx))
	if err != nil {
		return nil, fmt.Errorf("service: list providers: %w", err)
	}
	return ps, nil
}

// AdminUpdateProvider changes a provider.
func (s *Service) AdminUpdateProvider(ctx context.Context, meta RequestMeta, actor Actor, id uuid.UUID, in ProviderInput) (dbgen.OauthProvider, error) {
	current, err := s.AdminGetProvider(ctx, id)
	if err != nil {
		return dbgen.OauthProvider{}, err
	}
	if in.Slug != nil {
		return dbgen.OauthProvider{}, validationError(FieldError{Field: "slug", Message: "The slug can't be changed: it is in your apps' URLs."})
	}
	settings, verr := s.checkProvider(current.Type, in, &current)
	if verr != nil {
		return dbgen.OauthProvider{}, verr
	}
	p := dbgen.UpdateOAuthProviderParams{ProjectID: mustProject(ctx), ID: id, Now: s.now(), Scopes: in.Scopes, Enabled: in.Enabled,
		Name: in.Name, Issuer: in.Issuer, Settings: settings}
	if in.ClientID != nil {
		if strings.TrimSpace(*in.ClientID) == "" {
			return dbgen.OauthProvider{}, validationError(FieldError{Field: "client_id", Message: "Client ID cannot be empty."})
		}
		cid := strings.TrimSpace(*in.ClientID)
		p.ClientID = &cid
	}
	if in.ClientSecret != nil {
		if *in.ClientSecret == "" {
			return dbgen.OauthProvider{}, validationError(FieldError{Field: "client_secret", Message: "Client secret cannot be empty."})
		}
		sealed, err := s.Sealer.Seal(ctx, []byte(*in.ClientSecret), providerAAD(id))
		if err != nil {
			return dbgen.OauthProvider{}, err
		}
		p.ClientSecretEncrypted = sealed
	}
	provider, err := s.q.UpdateOAuthProvider(ctx, p)
	if notFound(err) {
		return dbgen.OauthProvider{}, ErrNotFound
	} else if err != nil {
		return dbgen.OauthProvider{}, fmt.Errorf("service: update provider: %w", err)
	}
	s.audit(ctx, meta, auditEntry{Actor: actor, Action: "provider.updated", TargetType: "provider", TargetID: id.String(),
		Details: map[string]any{"secret_rotated": in.ClientSecret != nil}})
	return provider, nil
}

// AdminDeleteProvider removes a provider.
func (s *Service) AdminDeleteProvider(ctx context.Context, meta RequestMeta, actor Actor, id uuid.UUID) error {
	n, err := s.q.DeleteOAuthProvider(ctx, dbgen.DeleteOAuthProviderParams{ID: id, ProjectID: mustProject(ctx)})
	if err != nil {
		return fmt.Errorf("service: delete provider: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	s.audit(ctx, meta, auditEntry{Actor: actor, Action: "provider.deleted", TargetType: "provider", TargetID: id.String()})
	return nil
}

// AdminCreateAPIKey creates an API key and returns the full key, which is
// shown once and never stored (M2M-1).
func (s *Service) AdminCreateAPIKey(ctx context.Context, meta RequestMeta, actor Actor, name string, scopes []string, expiresAt *time.Time) (dbgen.ApiKey, string, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 100 {
		return dbgen.ApiKey{}, "", validationError(FieldError{Field: "name", Message: "Name must be 1–100 characters."})
	}
	if len(scopes) == 0 {
		return dbgen.ApiKey{}, "", validationError(FieldError{Field: "scopes", Message: "Choose at least one scope."})
	}
	for _, sc := range scopes {
		if slices.Contains(instanceScopes, sc) && mustProject(ctx) != DefaultProjectID {
			return dbgen.ApiKey{}, "", validationError(FieldError{Field: "scopes", Message: fmt.Sprintf("Only keys in the default project can hold %s.", sc)})
		}
		if !slices.Contains(AllScopes, sc) {
			return dbgen.ApiKey{}, "", validationError(FieldError{Field: "scopes", Message: fmt.Sprintf("Unknown scope %q.", truncate(sc, 64))})
		}
	}
	if expiresAt != nil && !expiresAt.After(s.now()) {
		return dbgen.ApiKey{}, "", validationError(FieldError{Field: "expires_at", Message: "Must be in the future."})
	}
	slices.Sort(scopes)
	scopes = slices.Compact(scopes)

	key, prefix, hash := secrettoken.NewAPIKey()
	row, err := s.q.CreateApiKey(ctx, dbgen.CreateApiKeyParams{ProjectID: mustProject(ctx),
		ID: newID(), Name: name, Prefix: prefix, KeyHash: hash, Scopes: scopes, ExpiresAt: expiresAt, Now: s.now(),
	})
	if err != nil {
		return dbgen.ApiKey{}, "", fmt.Errorf("service: create api key: %w", err)
	}
	s.audit(ctx, meta, auditEntry{Actor: actor, Action: "api_key.created", TargetType: "api_key", TargetID: row.ID.String(),
		Details: map[string]any{"scopes": scopes}})
	return row, key, nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// AdminListAPIKeys lists API keys without their secrets.
func (s *Service) AdminListAPIKeys(ctx context.Context) ([]dbgen.ApiKey, error) {
	keys, err := s.q.ListApiKeys(ctx, mustProject(ctx))
	if err != nil {
		return nil, fmt.Errorf("service: list api keys: %w", err)
	}
	return keys, nil
}

// AdminGetAPIKey loads an API key.
func (s *Service) AdminGetAPIKey(ctx context.Context, id uuid.UUID) (dbgen.ApiKey, error) {
	key, err := s.q.GetApiKey(ctx, dbgen.GetApiKeyParams{ID: id, ProjectID: mustProject(ctx)})
	if notFound(err) {
		return dbgen.ApiKey{}, ErrNotFound
	} else if err != nil {
		return dbgen.ApiKey{}, fmt.Errorf("service: load api key: %w", err)
	}
	return key, nil
}

// AdminRevokeAPIKey revokes an API key (M2M-3). Idempotent.
func (s *Service) AdminRevokeAPIKey(ctx context.Context, meta RequestMeta, actor Actor, id uuid.UUID) error {
	if _, err := s.AdminGetAPIKey(ctx, id); err != nil {
		return err
	}
	now := s.now()
	n, err := s.q.RevokeApiKey(ctx, dbgen.RevokeApiKeyParams{ProjectID: mustProject(ctx), ID: id, Now: &now})
	if err != nil {
		return fmt.Errorf("service: revoke api key: %w", err)
	}
	if n > 0 {
		s.audit(ctx, meta, auditEntry{Actor: actor, Action: "api_key.revoked", TargetType: "api_key", TargetID: id.String()})
	}
	return nil
}

// AuditFilter selects audit events.
type AuditFilter struct {
	ActorID, TargetID, Action, Result string
	Since, Until                      *time.Time
	Limit                             int
	Cursor                            string
	// Instance lists deployment-level events (no project) instead.
	Instance bool
}

// AdminListAuditEvents returns a page of the audit log, newest first.
func (s *Service) AdminListAuditEvents(ctx context.Context, f AuditFilter) ([]dbgen.AuditEvent, string, error) {
	cur, err := decodeCursor(f.Cursor)
	if err != nil {
		return nil, "", err
	}
	limit := pageSize(f.Limit)
	params := dbgen.ListAuditEventsParams{ProjectID: mustProject(ctx), Instance: f.Instance,
		ActorID: strPtr(f.ActorID), TargetID: strPtr(f.TargetID), Action: strPtr(f.Action), Result: strPtr(f.Result),
		Since: f.Since, Until: f.Until, Lim: limit + 1,
	}
	if cur != nil {
		params.CursorOccurredAt, params.CursorID = &cur.T, &cur.ID
	}
	events, err := s.q.ListAuditEvents(ctx, params)
	if err != nil {
		return nil, "", fmt.Errorf("service: list audit events: %w", err)
	}
	next := ""
	if len(events) > int(limit) {
		events = events[:limit]
		last := events[len(events)-1]
		next = encodeCursor(last.OccurredAt, last.ID)
	}
	return events, next, nil
}

// AdminRotateSigningKey rotates the token signing key (SEC-11).
func (s *Service) AdminRotateSigningKey(ctx context.Context, meta RequestMeta, actor Actor) (string, error) {
	kid, err := s.Keys.Rotate(ctx)
	if err != nil {
		return "", err
	}
	s.audit(instanceScope(ctx), meta, auditEntry{Actor: actor, Action: "signing_key.rotated", TargetType: "signing_key", TargetID: kid})
	return kid, nil
}

// CreateAdmin creates the first operator account, or promotes an existing
// user (`og-auth admin create`). The account is active and verified; the
// operator must still enrol MFA before the Admin API accepts their session.
func (s *Service) CreateAdmin(ctx context.Context, rawEmail, pw string) (dbgen.User, error) {
	ctx = WithProject(ctx, DefaultProjectID) // operators live in the default project
	email, ok := normalizeEmail(rawEmail)
	if !ok {
		return dbgen.User{}, validationError(FieldError{Field: "email", Message: "Enter a valid email address."})
	}
	if verr := s.checkNewPassword(ctx, "password", pw); verr != nil {
		return dbgen.User{}, verr
	}
	hash, err := s.Hasher.Hash(ctx, pw)
	if err != nil {
		return dbgen.User{}, err
	}
	var user dbgen.User
	err = s.inTx(ctx, func(t *txScope) error {
		now := s.now()
		user, err = t.q.GetLiveUserByEmail(ctx, dbgen.GetLiveUserByEmailParams{Email: email, ProjectID: mustProject(ctx)})
		if notFound(err) {
			user, err = s.createUser(ctx, t.q, dbgen.CreateUserParams{ProjectID: mustProject(ctx),
				ID: newID(), Email: email, Status: statusActive, EmailVerifiedAt: &now,
				PublicMetadata: []byte("{}"), PrivateMetadata: []byte("{}"), ServerMetadata: []byte("{}"), Now: now,
			})
			if err != nil {
				return fmt.Errorf("service: create user: %w", err)
			}
			if _, err := t.q.CreateIdentity(ctx, dbgen.CreateIdentityParams{ProjectID: mustProject(ctx),
				ID: newID(), UserID: user.ID, Provider: providerPassword, ProviderSubject: user.ID.String(),
				ProviderEmail: &email, RawProfile: []byte("{}"), Now: now,
			}); err != nil {
				return fmt.Errorf("service: create identity: %w", err)
			}
		} else if err != nil {
			return fmt.Errorf("service: look up user: %w", err)
		} else if _, err := t.q.MarkUserEmailVerified(ctx, dbgen.MarkUserEmailVerifiedParams{ID: user.ID, Now: &now}); err != nil {
			return fmt.Errorf("service: verify user: %w", err)
		}
		if err := s.storePassword(ctx, t.q, user.ID, hash); err != nil {
			return err
		}
		role := adminRoleOwner
		if err := t.q.SetUserAdminRole(ctx, dbgen.SetUserAdminRoleParams{ID: user.ID, AdminRole: &role, Now: now}); err != nil {
			return fmt.Errorf("service: grant admin role: %w", err)
		}
		t.onCommit(func(ctx context.Context) {
			s.audit(ctx, RequestMeta{}, auditEntry{Actor: systemActor, Action: "admin.created", TargetType: "user", TargetID: user.ID.String()})
		})
		return nil
	})
	return user, err
}

// EnsureDashboardApp creates or refreshes the built-in app the admin
// dashboard signs in to, served by this server under /dashboard.
func (s *Service) EnsureDashboardApp(ctx context.Context) error {
	ctx = WithProject(ctx, DefaultProjectID)
	issuer := s.Config.Issuer()
	appURL := issuer + "/dashboard/"
	origin := issuer
	if u, err := url.Parse(issuer); err == nil {
		origin = u.Scheme + "://" + u.Host
	}
	_, err := s.q.UpsertApp(ctx, dbgen.UpsertAppParams{ProjectID: mustProject(ctx),
		ID: DashboardAppID, Name: "Og-Auth Dashboard", Type: "spa",
		RedirectUris: []string{appURL}, AllowedOrigins: []string{origin},
		TokenSettings: []byte("{}"), AppUrl: &appURL, Now: s.now(),
	})
	if err != nil {
		return fmt.Errorf("service: ensure dashboard app: %w", err)
	}
	return nil
}

// AllowedOrigins returns every origin any app allows for CORS (SEC-9).
func (s *Service) AllowedOrigins(ctx context.Context) ([]string, error) {
	return s.allowedOrigins(ctx, s.q)
}

func (s *Service) allowedOrigins(ctx context.Context, q *dbgen.Queries) ([]string, error) {
	origins, err := q.ListAllowedOrigins(ctx)
	if err != nil {
		return nil, fmt.Errorf("service: list allowed origins: %w", err)
	}
	return origins, nil
}

// PublicApp is what an unauthenticated sign-in screen may know about an app.
type PublicApp struct {
	ID        uuid.UUID
	Name      string
	Providers []string
	// OIDCProviders are generic providers: slug and name.
	OIDCProviders [][2]string
	Appearance    Appearance
}

// GetPublicApp returns an app's name and enabled social providers.
func (s *Service) GetPublicApp(ctx context.Context, id uuid.UUID) (*PublicApp, error) {
	app, err := s.q.GetApp(ctx, id)
	if notFound(err) || (err == nil && (app.Type == "m2m" || app.Type == appTypeOIDC)) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, fmt.Errorf("service: load app: %w", err)
	}
	providers, err := s.q.ListOAuthProviders(ctx, app.ProjectID)
	if err != nil {
		return nil, fmt.Errorf("service: list providers: %w", err)
	}
	out := &PublicApp{ID: app.ID, Name: app.Name, Providers: []string{}}
	_ = json.Unmarshal(app.Appearance, &out.Appearance)
	for _, p := range providers {
		switch {
		case !p.Enabled:
		case p.Type == providerTypeOIDC && p.Slug != nil && p.Name != nil:
			out.OIDCProviders = append(out.OIDCProviders, [2]string{*p.Slug, *p.Name})
		default:
			out.Providers = append(out.Providers, p.Type)
		}
	}
	return out, nil
}

func derefInt(p **int32) *int32 {
	if p == nil {
		return nil
	}
	return *p
}
