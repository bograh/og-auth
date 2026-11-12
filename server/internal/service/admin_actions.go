package service

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/og-auth/og-auth/server/internal/db/dbgen"
	"github.com/og-auth/og-auth/server/internal/keys"
	ogmail "github.com/og-auth/og-auth/server/internal/mail"
	"github.com/og-auth/og-auth/server/internal/revocation"
	"github.com/og-auth/og-auth/server/internal/secrettoken"
)

// Operator roles (DASH-11).
const (
	OperatorOwner   = "owner"
	OperatorAdmin   = "admin"
	OperatorSupport = "support"
	OperatorViewer  = "viewer"

	amrImpersonation = "imp"
	maxImpersonation = time.Hour
	ReasonKillSwitch = "policy"
)

// OperatorScopes maps each operator role to what it may do. Owners can do
// everything, including managing operators; admins everything else except
// rotating or revoking signing keys; support can look and take the
// account actions a help desk needs; viewers can only look.
func OperatorScopes(role string) []string {
	var reads []string
	for _, s := range AllScopes {
		if strings.HasSuffix(s, ":read") {
			reads = append(reads, s)
		}
	}
	switch role {
	case OperatorOwner:
		return slices.Clone(AllScopes)
	case OperatorAdmin:
		return slices.DeleteFunc(slices.Clone(AllScopes), func(s string) bool { return s == ScopeOperators || s == ScopeSigningKeys })
	case OperatorSupport:
		return []string{ScopeUsersRead, ScopeUsersActions, ScopeSessionsRead, ScopeSessionsWrite, ScopeAuditRead,
			ScopeOrgsRead, ScopeRolesRead, ScopeAppsRead, ScopeProvidersRead, ScopeWebhooksRead, ScopeTemplatesRead}
	case OperatorViewer:
		return reads
	}
	return nil
}

// Scopes returns what the caller may do.
func (a *AdminPrincipal) Scopes() []string { return slices.Clone(a.scopes) }

// Role returns the operator role, the workspace role for a workspace
// member, or "" for an API key.
func (a *AdminPrincipal) Role() string {
	if a.workspaceRole != "" {
		return a.workspaceRole
	}
	return a.role
}

// errImpersonating blocks sensitive self-service while an operator is
// acting as the user: those changes must come from the user.
var errImpersonating = newError(http.StatusForbidden, "impersonation_restricted", "This can't be done while impersonating a user.")

func forbidImpersonation(p *Principal) error {
	if p.Session.ImpersonatorID != nil {
		return errImpersonating
	}
	return nil
}

// AdminDisableUser disables an account and signs the user out (USR-5).
func (s *Service) AdminDisableUser(ctx context.Context, meta RequestMeta, actor Actor, id uuid.UUID) (*UserDetail, error) {
	status := statusDisabled
	return s.AdminUpdateUser(ctx, meta, actor, id, AdminUserInput{Status: &status})
}

// AdminEnableUser re-enables a disabled or locked account.
func (s *Service) AdminEnableUser(ctx context.Context, meta RequestMeta, actor Actor, id uuid.UUID) (*UserDetail, error) {
	status := statusActive
	return s.AdminUpdateUser(ctx, meta, actor, id, AdminUserInput{Status: &status})
}

// AdminResetMFA removes a user's authenticator apps and recovery codes,
// for someone who lost their phone, and signs them out everywhere.
func (s *Service) AdminResetMFA(ctx context.Context, meta RequestMeta, actor Actor, id uuid.UUID) error {
	return s.inTx(ctx, func(t *txScope) error {
		user, err := t.q.GetUserForUpdate(ctx, dbgen.GetUserForUpdateParams{ID: id, ProjectID: mustProject(ctx)})
		if notFound(err) || (err == nil && user.DeletedAt != nil) {
			return ErrNotFound
		} else if err != nil {
			return fmt.Errorf("service: load user: %w", err)
		}
		return s.removeFactorsTx(ctx, t, meta, user, nil, nil, actor)
	})
}

// AdminForcePasswordReset removes the user's password, signs them out
// everywhere and emails a reset link: the next sign-in needs a new password.
func (s *Service) AdminForcePasswordReset(ctx context.Context, meta RequestMeta, actor Actor, id, appID uuid.UUID) error {
	ctx, app, err := s.enterApp(ctx, appID)
	if err != nil {
		return err
	}
	return s.inTx(ctx, func(t *txScope) error {
		user, err := t.q.GetUserForUpdate(ctx, dbgen.GetUserForUpdateParams{ID: id, ProjectID: mustProject(ctx)})
		if notFound(err) || (err == nil && user.DeletedAt != nil) {
			return ErrNotFound
		} else if err != nil {
			return fmt.Errorf("service: load user: %w", err)
		}
		if err := t.q.DeletePasswordCredential(ctx, id); err != nil {
			return fmt.Errorf("service: remove password: %w", err)
		}
		token, err := s.newVerificationToken(ctx, t.q, id, purposeReset, user.Email, 24*time.Hour)
		if err != nil {
			return err
		}
		data := actionLink(app, "reset_password", token)
		data.ExpiresIn = "24 hours"
		if err := s.Email.EnqueueEmail(ctx, t.tx, user.Email, ogmail.KindResetPassword, data); err != nil {
			return err
		}
		t.onCommit(func(ctx context.Context) {
			s.audit(ctx, meta, auditEntry{Actor: actor, Action: "user.password_reset_forced", TargetType: "user", TargetID: id.String()})
		})
		return s.revokeUserSessionsTx(ctx, t, meta, id, nil, ReasonAdmin, actor)
	})
}

// ImpersonationResult is a session an operator opened as a user.
type ImpersonationResult struct {
	Tokens    *Tokens
	ExpiresAt time.Time
	// HandoffURL opens the app in a browser as the user: single use, for
	// two minutes. Set when a redirect URI was given.
	HandoffURL string
}

// AdminImpersonate opens a time-boxed session as the user (USR-5, SEC-15).
// Only a signed-in operator can do this, never an API key, and never as
// another operator. The session is marked in the user's session list, the
// token carries an "act" claim naming the operator, and sensitive account
// changes are refused inside it.
func (s *Service) AdminImpersonate(ctx context.Context, meta RequestMeta, a *AdminPrincipal, userID, appID uuid.UUID, reason string, duration time.Duration, redirectURI string) (*ImpersonationResult, error) {
	if a.apiKey {
		return nil, newError(http.StatusForbidden, "operator_required", "Impersonation needs a signed-in operator, not an API key.")
	}
	reason = strings.TrimSpace(reason)
	if reason == "" || len(reason) > 500 {
		return nil, validationError(FieldError{Field: "reason", Message: "Give a reason (it is recorded in the audit log)."})
	}
	if duration <= 0 || duration > maxImpersonation {
		duration = 15 * time.Minute
	}
	operatorID, err := uuid.Parse(a.Actor.ID)
	if err != nil {
		return nil, ErrForbidden
	}
	ctx, app, err := s.enterApp(ctx, appID)
	if err != nil {
		return nil, err
	}
	if redirectURI != "" {
		switch {
		case !cookieMode(app):
			return nil, validationError(FieldError{Field: "redirect_uri", Message: "Only browser apps can be opened from the dashboard."})
		case !slices.Contains(app.RedirectUris, redirectURI):
			return nil, validationError(FieldError{Field: "redirect_uri", Message: "Choose one of the app's redirect URIs."})
		case s.Redis == nil:
			return nil, errOAuthUnavailable
		}
	}
	var res *ImpersonationResult
	err = s.inTx(ctx, func(t *txScope) error {
		user, err := t.q.GetUser(ctx, dbgen.GetUserParams{ID: userID, ProjectID: mustProject(ctx)})
		if notFound(err) || (err == nil && user.DeletedAt != nil) {
			return ErrNotFound
		} else if err != nil {
			return fmt.Errorf("service: load user: %w", err)
		}
		if user.AdminRole != nil {
			return newError(http.StatusForbidden, "cannot_impersonate_operator", "Operators cannot be impersonated.")
		}
		if user.Status != statusActive {
			return newError(http.StatusConflict, "user_not_active", "Only active users can be impersonated.")
		}
		now := s.now()
		session, err := t.q.CreateSession(ctx, dbgen.CreateSessionParams{ProjectID: mustProject(ctx),
			ID: newID(), UserID: user.ID, AppID: app.ID, Amr: []string{amrImpersonation},
			Ip: meta.ipPtr(), UserAgent: meta.uaPtr(), DeviceLabel: strPtr("Support session"), Geo: s.geoJSON(meta),
			Now: now, ExpiresAt: now.Add(duration), IdleExpiresAt: now.Add(duration), ImpersonatorID: &operatorID,
		})
		if err != nil {
			return fmt.Errorf("service: create session: %w", err)
		}
		tokens, err := s.issueTokens(ctx, t, user, app, session, newID(), nil)
		if err != nil {
			return err
		}
		res = &ImpersonationResult{Tokens: tokens, ExpiresAt: session.ExpiresAt}
		t.emit(ctx, EventSessionCreated, map[string]any{"session_id": session.ID, "user_id": user.ID, "app_id": app.ID,
			"impersonator_id": operatorID})
		t.onCommit(func(ctx context.Context) {
			s.audit(ctx, meta, auditEntry{Actor: a.Actor, Action: "user.impersonated", TargetType: "user", TargetID: user.ID.String(),
				Details: map[string]any{"reason": reason, "session_id": session.ID, "minutes": int(duration.Minutes())}})
		})
		return nil
	})
	if err != nil || redirectURI == "" {
		return res, err
	}
	token, _ := secrettoken.NewOpaque()
	raw, _ := json.Marshal(supportHandoff{Session: res.Tokens.SessionID, App: app.ID, RedirectURI: redirectURI})
	if err := s.Redis.Set(ctx, supportHandoffKey(token), raw, supportHandoffTTL).Err(); err != nil {
		return nil, errOAuthUnavailable
	}
	res.HandoffURL = s.Config.Issuer() + "/v1/support/handoff?token=" + url.QueryEscape(token)
	return res, nil
}

// A support handoff opens a browser app as the impersonated user. The
// operator opens the link in a private window, so the dashboard's own
// session cookie (same issuer host) is left alone; the handoff sets the
// support session's refresh cookie and sends the browser to the app.

const supportHandoffTTL = 2 * time.Minute

type supportHandoff struct {
	Session     uuid.UUID `json:"s"`
	App         uuid.UUID `json:"a"`
	RedirectURI string    `json:"r"`
}

var errBadHandoff = newError(http.StatusBadRequest, "invalid_handoff", "This support link is invalid, used or expired. Start a new support session.")

func supportHandoffKey(token string) string {
	return "support:handoff:" + hex.EncodeToString(secrettoken.Hash(token))
}

// RedeemSupportHandoff uses a handoff link once: it issues tokens in the
// support session and returns where to send the browser.
func (s *Service) RedeemSupportHandoff(ctx context.Context, meta RequestMeta, token string) (*OAuthResult, error) {
	if err := s.allowIP(ctx, "support:handoff", meta, 30); err != nil {
		return nil, err
	}
	if s.Redis == nil || token == "" || len(token) > 512 {
		return nil, errBadHandoff
	}
	raw, err := s.Redis.GetDel(ctx, supportHandoffKey(token)).Bytes()
	if err != nil {
		return nil, errBadHandoff
	}
	var h supportHandoff
	if json.Unmarshal(raw, &h) != nil {
		return nil, errBadHandoff
	}
	ctx, app, err := s.enterApp(ctx, h.App)
	if err != nil {
		return nil, errBadHandoff
	}
	var tokens *Tokens
	err = s.inTx(ctx, func(t *txScope) error {
		session, err := t.q.GetSessionForUpdate(ctx, h.Session)
		now := s.now()
		if err != nil || session.ProjectID != app.ProjectID || session.AppID != app.ID || session.ImpersonatorID == nil ||
			session.RevokedAt != nil || !now.Before(session.ExpiresAt) {
			return errBadHandoff
		}
		user, err := t.q.GetUser(ctx, dbgen.GetUserParams{ID: session.UserID, ProjectID: app.ProjectID})
		if err != nil || user.Status != statusActive {
			return errBadHandoff
		}
		tokens, err = s.issueTokens(ctx, t, user, app, session, newID(), nil)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &OAuthResult{RedirectURL: redirectWithParams(h.RedirectURI, map[string]string{"og_action": "signed_in"}), Tokens: tokens}, nil
}

// BulkRevokeInput selects sessions to revoke (REV-4). Exactly one field.
type BulkRevokeInput struct {
	AppID *uuid.UUID
	OrgID *uuid.UUID
	// All is the emergency kill switch for the current project.
	All bool
	// Instance is the kill switch for every project at once. Owners only,
	// from a dashboard session.
	Instance bool
}

// AdminBulkRevoke revokes every session of an app, an organization, the
// project, or the whole instance. It returns how many sessions were revoked.
func (s *Service) AdminBulkRevoke(ctx context.Context, meta RequestMeta, a *AdminPrincipal, in BulkRevokeInput) (int, error) {
	actor := a.Actor
	project := mustProject(ctx)
	// The instance-wide switch is for unrestricted owners: an operator held
	// to some projects, or a workspace member, must not reach the rest.
	if in.Instance && (a.apiKey || a.role != adminRoleOwner || a.restricted) {
		return 0, newError(http.StatusForbidden, "owner_required", "Only an owner can sign out every project at once.")
	}
	chosen := 0
	for _, set := range []bool{in.AppID != nil, in.OrgID != nil, in.All, in.Instance} {
		if set {
			chosen++
		}
	}
	if chosen != 1 {
		return 0, validationError(FieldError{Field: "app_id", Message: "Set exactly one of app_id, org_id, all or instance."})
	}
	count := 0
	err := s.inTx(ctx, func(t *txScope) error {
		now := s.now()
		reason := ReasonAdmin
		var ids []uuid.UUID
		var err error
		switch {
		case in.AppID != nil:
			if _, err := t.q.GetProjectApp(ctx, dbgen.GetProjectAppParams{ID: *in.AppID, ProjectID: project}); notFound(err) {
				return ErrNotFound
			} else if err != nil {
				return fmt.Errorf("service: load app: %w", err)
			}
			ids, err = t.q.RevokeAppSessions(ctx, dbgen.RevokeAppSessionsParams{ProjectID: mustProject(ctx), AppID: *in.AppID, Now: &now, Reason: &reason})
		case in.OrgID != nil:
			if _, err := t.q.GetOrganization(ctx, dbgen.GetOrganizationParams{ID: *in.OrgID, ProjectID: project}); notFound(err) {
				return ErrNotFound
			} else if err != nil {
				return fmt.Errorf("service: load organization: %w", err)
			}
			ids, err = t.q.RevokeOrgSessions(ctx, dbgen.RevokeOrgSessionsParams{ProjectID: mustProject(ctx), OrgID: in.OrgID, Now: &now, Reason: &reason})
		default:
			reason = ReasonKillSwitch
			// The epoch is per project, or NULL for the instance-wide switch.
			var scope *uuid.UUID
			if !in.Instance {
				scope = &project
			}
			var rows []dbgen.RevokeAllSessionsRow
			rows, err = t.q.RevokeAllSessions(ctx, dbgen.RevokeAllSessionsParams{ProjectID: scope, Now: &now, Reason: &reason})
			for _, r := range rows {
				ids = append(ids, r.ID)
			}
			if err == nil {
				validAfter := now.Truncate(time.Second).Add(time.Second)
				err = t.q.InsertRevocationEpoch(ctx, dbgen.InsertRevocationEpochParams{ProjectID: scope, ValidAfter: validAfter, Reason: "kill_switch", Now: now})
				t.onFinish(func(context.Context) { s.hot.epochs.clear() })
				ev := revocation.Event{Type: revocation.TypeGlobal, At: validAfter, Reason: reason}
				if scope != nil {
					ev.Project = project
				}
				t.onCommit(func(ctx context.Context) { s.Hub.Publish(ctx, ev) })
			}
		}
		if err != nil {
			return fmt.Errorf("service: bulk revoke: %w", err)
		}
		count = len(ids)
		if !in.All && !in.Instance {
			// One event per session would be millions for the kill switch;
			// SDKs learn about that one from the global epoch instead.
			for _, sid := range ids {
				t.emit(ctx, EventSessionRevoked, map[string]any{"session_id": sid, "reason": reason})
			}
		}
		t.onCommit(func(ctx context.Context) {
			if !in.All && !in.Instance {
				for _, sid := range ids {
					s.publishSessionRevoked(ctx, sid, now, reason)
				}
			}
			s.audit(ctx, meta, auditEntry{Actor: actor, Action: "session.bulk_revoked", Details: map[string]any{
				"app_id": in.AppID, "org_id": in.OrgID, "all": in.All, "instance": in.Instance, "count": count}})
		})
		return nil
	})
	return count, err
}

// Introspection is an RFC 7662 introspection response.
type Introspection struct {
	Active    bool       `json:"active"`
	TokenType string     `json:"token_type,omitempty"`
	Subject   string     `json:"sub,omitempty"`
	ClientID  string     `json:"client_id,omitempty"`
	SessionID string     `json:"sid,omitempty"`
	ExpiresAt int64      `json:"exp,omitempty"`
	IssuedAt  int64      `json:"iat,omitempty"`
	Issuer    string     `json:"iss,omitempty"`
	OrgID     *uuid.UUID `json:"org_id,omitempty"`
	Roles     []string   `json:"roles,omitempty"`
	Perms     []string   `json:"perms,omitempty"`
	AMR       []string   `json:"amr,omitempty"`
	Actor     *uuid.UUID `json:"act_sub,omitempty"`
}

// Introspect reports whether a token is currently valid (REV-7), for
// services that cannot run an SDK. Unlike local verification, it checks
// revocation against the database, so the answer is exact.
func (s *Service) Introspect(ctx context.Context, token, hint string) (*Introspection, error) {
	inactive := &Introspection{Active: false}
	if token == "" || len(token) > 8192 {
		return inactive, nil
	}
	if hint != "refresh_token" && !strings.HasPrefix(token, "rt_") {
		p, err := s.Authenticate(ctx, token)
		if err != nil {
			var se *Error
			if errors.As(err, &se) {
				return inactive, nil
			}
			return nil, err
		}
		// Another project's token is, to this caller, not a token at all.
		if p.Session.ProjectID != mustProject(ctx) {
			return inactive, nil
		}
		claims, err := s.Tokens.Verify(ctx, token)
		if err != nil {
			return inactive, nil //nolint:nilerr // verified a moment ago; treat any change as inactive
		}
		return &Introspection{
			Active: true, TokenType: "access_token", Subject: p.User.ID.String(), ClientID: p.Session.AppID.String(),
			SessionID: p.Session.ID.String(), ExpiresAt: claims.ExpiresAt.Unix(), IssuedAt: claims.IssuedAt.Unix(),
			Issuer: s.issuer(ctx), OrgID: claims.OrgID, Roles: claims.Roles, Perms: claims.Permissions, AMR: claims.AMR,
			Actor: claims.ActorID,
		}, nil
	}
	id, hash, ok := secrettoken.ParseRefresh(token)
	if !ok {
		return inactive, nil
	}
	rt, err := s.q.GetRefreshToken(ctx, id)
	if notFound(err) {
		return inactive, nil
	} else if err != nil {
		return nil, fmt.Errorf("service: load refresh token: %w", err)
	}
	now := s.now()
	if !secrettoken.Equal(rt.TokenHash, hash) || rt.RotatedAt != nil || !now.Before(rt.ExpiresAt) {
		return inactive, nil
	}
	session, err := s.q.GetProjectSession(ctx, dbgen.GetProjectSessionParams{ID: rt.SessionID, ProjectID: mustProject(ctx)})
	if err != nil || !sessionLive(session, now) {
		return inactive, nil //nolint:nilerr // a missing (or another project's) session is simply inactive
	}
	return &Introspection{
		Active: true, TokenType: "refresh_token", Subject: session.UserID.String(), ClientID: session.AppID.String(),
		SessionID: session.ID.String(), ExpiresAt: rt.ExpiresAt.Unix(), IssuedAt: rt.CreatedAt.Unix(), Issuer: s.issuer(ctx),
	}, nil
}

// AdminListSigningKeys lists signing keys and their state.
func (s *Service) AdminListSigningKeys(ctx context.Context) ([]keys.KeyInfo, error) {
	return s.Keys.List(ctx)
}

// AdminRevokeSigningKey withdraws a compromised signing key (REV-8).
// Strict-mode SDKs drop it at once; others within their JWKS refresh.
func (s *Service) AdminRevokeSigningKey(ctx context.Context, meta RequestMeta, actor Actor, kid string) error {
	if err := s.Keys.Revoke(ctx, kid); errors.Is(err, keys.ErrUnknownKey) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	s.Hub.Publish(ctx, revocation.Event{Type: revocation.TypeKey, Kid: kid, At: s.now()})
	s.audit(instanceScope(ctx), meta, auditEntry{Actor: actor, Action: "signing_key.revoked", TargetType: "signing_key", TargetID: kid})
	return nil
}

// AdminListOperators lists the users who can use the dashboard.
func (s *Service) AdminListOperators(ctx context.Context) ([]dbgen.User, error) {
	ops, err := s.q.ListOperators(ctx)
	if err != nil {
		return nil, fmt.Errorf("service: list operators: %w", err)
	}
	return ops, nil
}

// AdminSetOperatorRole grants, changes or (with "") removes a user's
// operator role. The last owner cannot be demoted, so the deployment is
// never left without someone who can manage operators.
func (s *Service) AdminSetOperatorRole(ctx context.Context, meta RequestMeta, actor Actor, userID uuid.UUID, role string) error {
	if role != "" && OperatorScopes(role) == nil {
		return validationError(FieldError{Field: "role", Message: "Must be owner, admin, support or viewer."})
	}
	return s.inTx(ctx, func(t *txScope) error {
		// Operators are always users of the default project.
		user, err := t.q.GetUserForUpdate(ctx, dbgen.GetUserForUpdateParams{ID: userID, ProjectID: DefaultProjectID})
		if notFound(err) || (err == nil && user.DeletedAt != nil) {
			return ErrNotFound
		} else if err != nil {
			return fmt.Errorf("service: load user: %w", err)
		}
		if user.AdminRole != nil && *user.AdminRole == OperatorOwner && role != OperatorOwner {
			owners, err := t.q.CountOwners(ctx)
			if err != nil {
				return fmt.Errorf("service: count owners: %w", err)
			}
			if owners <= 1 {
				return newError(http.StatusConflict, "last_owner", "Make another operator an owner first.")
			}
		}
		if role == OperatorOwner && user.OperatorRestricted {
			return newError(http.StatusConflict, "operator_restricted", "Lift this operator's project limit before making them an owner.")
		}
		if err := t.q.SetUserAdminRole(ctx, dbgen.SetUserAdminRoleParams{ID: userID, AdminRole: strPtr(role), Now: s.now()}); err != nil {
			return fmt.Errorf("service: set operator role: %w", err)
		}
		t.onCommit(func(ctx context.Context) {
			s.audit(instanceScope(ctx), meta, auditEntry{Actor: actor, Action: "operator.role_set", TargetType: "user", TargetID: userID.String(),
				Details: map[string]any{"role": role}})
		})
		return nil
	})
}

// OperatorProjects maps restricted operators to the projects they may enter.
func (s *Service) OperatorProjects(ctx context.Context) (map[uuid.UUID][]uuid.UUID, error) {
	rows, err := s.q.ListAllOperatorProjects(ctx)
	if err != nil {
		return nil, fmt.Errorf("service: list operator projects: %w", err)
	}
	out := map[uuid.UUID][]uuid.UUID{}
	for _, r := range rows {
		out[r.UserID] = append(out[r.UserID], r.ProjectID)
	}
	return out, nil
}

// AdminSetOperatorProjects limits an operator to projects (ids or slugs),
// or with nil lifts the limit (GAP-020). Owners can't be limited: someone
// must always be able to manage the deployment.
func (s *Service) AdminSetOperatorProjects(ctx context.Context, meta RequestMeta, actor Actor, userID uuid.UUID, refs []string) error {
	var ids []uuid.UUID
	for _, ref := range refs {
		proj, err := s.ResolveProject(ctx, ref)
		if err != nil {
			return validationError(FieldError{Field: "projects", Message: fmt.Sprintf("No project %q.", truncate(ref, 64))})
		}
		if !slices.Contains(ids, proj.ID) {
			ids = append(ids, proj.ID)
		}
	}
	if refs != nil && len(ids) == 0 {
		return validationError(FieldError{Field: "projects", Message: "List at least one project, or send null to lift the limit."})
	}
	return s.inTx(ctx, func(t *txScope) error {
		user, err := t.q.GetUserForUpdate(ctx, dbgen.GetUserForUpdateParams{ID: userID, ProjectID: DefaultProjectID})
		if notFound(err) || (err == nil && (user.DeletedAt != nil || user.AdminRole == nil)) {
			return ErrNotFound
		} else if err != nil {
			return fmt.Errorf("service: load operator: %w", err)
		}
		if refs != nil && *user.AdminRole == OperatorOwner {
			return newError(http.StatusConflict, "owner_unrestricted", "Owners work across the whole deployment. Change the role first.")
		}
		if err := t.q.ClearOperatorProjects(ctx, userID); err != nil {
			return fmt.Errorf("service: clear operator projects: %w", err)
		}
		if len(ids) > 0 {
			if err := t.q.AddOperatorProjects(ctx, dbgen.AddOperatorProjectsParams{UserID: userID, Projects: ids}); err != nil {
				return fmt.Errorf("service: set operator projects: %w", err)
			}
		}
		if err := t.q.SetOperatorRestricted(ctx, dbgen.SetOperatorRestrictedParams{ID: userID, Restricted: refs != nil, Now: s.now()}); err != nil {
			return fmt.Errorf("service: set operator restriction: %w", err)
		}
		t.onCommit(func(ctx context.Context) {
			s.audit(instanceScope(ctx), meta, auditEntry{Actor: actor, Action: "operator.projects_set", TargetType: "user", TargetID: userID.String(),
				Details: map[string]any{"projects": ids, "restricted": refs != nil}})
		})
		return nil
	})
}

// networkOf returns the /24 (IPv4) or /48 (IPv6) containing ip: close
// enough to "the same network" for new-device alerts.
func networkOf(ip netip.Addr) netip.Prefix {
	bits := 48
	if ip.Is4() {
		bits = 24
	}
	p, _ := ip.Prefix(bits)
	return p
}

// maybeAlertNewDevice emails the user after a sign-in from a device and
// network not seen before (NTF-3). Their very first sign-in is not news.
func (s *Service) maybeAlertNewDevice(ctx context.Context, t *txScope, user dbgen.User, app dbgen.App, session dbgen.Session, meta RequestMeta) error {
	if !s.settings(ctx).NewDeviceAlerts || !meta.IP.IsValid() || session.ImpersonatorID != nil {
		return nil
	}
	total, err := t.q.CountUserSessions(ctx, user.ID)
	if err != nil || total <= 1 {
		return err
	}
	seen, err := t.q.CountRecentDeviceSessions(ctx, dbgen.CountRecentDeviceSessionsParams{
		UserID: user.ID, ExcludeID: session.ID, DeviceLabel: session.DeviceLabel, Network: networkOf(meta.IP.Unmap()),
	})
	if err != nil || seen > 0 {
		return err
	}
	device := "an unknown device"
	if session.DeviceLabel != nil {
		device = *session.DeviceLabel
	}
	return s.Email.EnqueueEmail(ctx, t.tx, user.Email, ogmail.KindNewDevice,
		ogmail.Data{AppName: app.Name, Detail: fmt.Sprintf("%s, IP address %s", device, meta.IP.Unmap())})
}
