package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/og-auth/og-auth/server/internal/accesstoken"
	"github.com/og-auth/og-auth/server/internal/db/dbgen"
	"github.com/og-auth/og-auth/server/internal/metrics"
	"github.com/og-auth/og-auth/server/internal/revocation"
	"github.com/og-auth/og-auth/server/internal/secrettoken"
)

// Revocation reasons (REV-6).
const (
	ReasonUserLogout     = "user_logout"
	ReasonAdmin          = "admin"
	ReasonPasswordChange = "password_change"
	ReasonTokenReuse     = "token_reuse"
	ReasonExpired        = "expired"
	ReasonPolicy         = "policy"
)

// Authentication method references (amr claim).
const (
	amrPassword = "pwd"
	amrOTP      = "otp"
	amrMFA      = "mfa"
)

// sessionTouchInterval throttles last-active updates on refresh (SES-8).
const sessionTouchInterval = time.Minute

// Tokens is the result of a successful authentication or refresh.
type Tokens struct {
	AccessToken  string    `json:"access_token"`
	ExpiresIn    int       `json:"expires_in"`
	RefreshToken string    `json:"refresh_token"`
	SessionID    uuid.UUID `json:"session_id"`
	// RefreshExpiresAt bounds the refresh cookie's lifetime.
	RefreshExpiresAt time.Time `json:"refresh_expires_at"`
	// CookieMode is true for browser apps: the refresh token must be sent as
	// an HttpOnly cookie and left out of the response body (SES-5).
	CookieMode bool `json:"cookie_mode"`
}

// lifetimes are the effective token and session lifetimes for an app.
type lifetimes struct {
	access, refresh, absolute, idle time.Duration
}

func (s *Service) lifetimesFor(ctx context.Context, app dbgen.App) lifetimes {
	// Deployment defaults, then the project's, then the app's own.
	e := s.settingsFor(ctx, app.ProjectID)
	sec := func(n int) time.Duration { return time.Duration(n) * time.Second }
	lt := lifetimes{access: sec(e.AccessTTL), refresh: sec(e.RefreshTTL), absolute: sec(e.SessionAbsoluteTTL), idle: sec(e.SessionIdleTTL)}
	var override struct {
		Access   int `json:"access_ttl"`
		Refresh  int `json:"refresh_ttl"`
		Absolute int `json:"session_absolute_ttl"`
		Idle     int `json:"session_idle_ttl"`
	}
	if json.Unmarshal(app.TokenSettings, &override) != nil {
		return lt
	}
	set := func(dst *time.Duration, seconds int) {
		if seconds > 0 {
			*dst = time.Duration(seconds) * time.Second
		}
	}
	set(&lt.access, override.Access)
	set(&lt.refresh, override.Refresh)
	set(&lt.absolute, override.Absolute)
	set(&lt.idle, override.Idle)
	return lt
}

func cookieMode(app dbgen.App) bool { return app.Type == "spa" || app.Type == "web" }

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// startSession creates a session and its first refresh token (SES-1, SES-2).
func (s *Service) startSession(ctx context.Context, t *txScope, user dbgen.User, app dbgen.App, amr []string, meta RequestMeta) (*Tokens, error) {
	now := s.now()
	lt := s.lifetimesFor(ctx, app)
	expires := now.Add(lt.absolute)
	if err := s.checkProjectActive(ctx, t.q, app.ProjectID); err != nil {
		return nil, err
	}
	if err := s.enforceSessionLimit(ctx, t, meta, user, app); err != nil {
		return nil, err
	}
	// The (project_id, user_id) and (project_id, app_id) foreign keys refuse
	// a session joining a user and an app from different projects.
	session, err := t.q.CreateSession(ctx, dbgen.CreateSessionParams{ProjectID: app.ProjectID,
		ID: newID(), UserID: user.ID, AppID: app.ID, Amr: amr,
		Ip: meta.ipPtr(), UserAgent: meta.uaPtr(), DeviceLabel: strPtr(deviceLabel(meta.UserAgent)), Geo: s.geoJSON(meta),
		Now: now, ExpiresAt: expires, IdleExpiresAt: minTime(now.Add(lt.idle), expires),
	})
	if err != nil {
		return nil, fmt.Errorf("service: create session: %w", err)
	}
	tokens, err := s.issueTokens(ctx, t, user, app, session, newID(), nil)
	if err != nil {
		return nil, err
	}
	if err := s.maybeAlertNewDevice(ctx, t, user, app, session, meta); err != nil {
		return nil, err
	}
	t.onCommit(func(context.Context) { metrics.SignIns.WithLabelValues(signInMethod(amr), "success").Inc() })
	t.emit(ctx, EventSessionCreated, map[string]any{"session_id": session.ID, "user_id": user.ID, "app_id": app.ID, "amr": amr,
		"device": session.DeviceLabel})
	t.onCommit(func(ctx context.Context) {
		s.audit(ctx, meta, auditEntry{Actor: userActor(user.ID), Action: "session.created", TargetType: "session",
			TargetID: session.ID.String(), Details: map[string]any{"app_id": app.ID, "amr": amr}})
	})
	return tokens, nil
}

// issueTokens stores a new refresh token in family and signs an access token.
func (s *Service) issueTokens(ctx context.Context, t *txScope, user dbgen.User, app dbgen.App, session dbgen.Session, family uuid.UUID, parent *uuid.UUID) (*Tokens, error) {
	now := s.now()
	lt := s.lifetimesFor(ctx, app)

	refreshID := newID()
	refresh, hash := secrettoken.NewRefresh(refreshID)
	refreshExpires := minTime(now.Add(lt.refresh), session.ExpiresAt)
	var err error
	if parent != nil {
		// A refresh: the presented token is marked rotated in the same
		// statement.
		err = t.q.RotateRefreshToken(ctx, dbgen.RotateRefreshTokenParams{
			ID: refreshID, SessionID: session.ID, FamilyID: family, TokenHash: hash,
			ParentID: parent, ExpiresAt: refreshExpires, Now: now,
		})
	} else {
		err = t.q.CreateRefreshToken(ctx, dbgen.CreateRefreshTokenParams{
			ID: refreshID, SessionID: session.ID, FamilyID: family, TokenHash: hash,
			ExpiresAt: refreshExpires, Now: now,
		})
	}
	if err != nil {
		return nil, fmt.Errorf("service: store refresh token: %w", err)
	}

	access, expiresIn, err := s.signAccess(ctx, t, user, app, session)
	if err != nil {
		return nil, err
	}
	return &Tokens{
		AccessToken: access, ExpiresIn: expiresIn, RefreshToken: refresh,
		SessionID: session.ID, RefreshExpiresAt: refreshExpires, CookieMode: cookieMode(app),
	}, nil
}

// signAccess signs an access token for the session's current state.
func (s *Service) signAccess(ctx context.Context, t *txScope, user dbgen.User, app dbgen.App, session dbgen.Session) (string, int, error) {
	now := s.now()
	lt := s.lifetimesFor(ctx, app)
	// After "revoke all sessions", SDKs reject tokens issued before
	// tokens_valid_after. That instant is rounded up to a whole second, so a
	// token minted in the same second must carry it as iat to stay valid.
	issuedAt := now
	if user.TokensValidAfter != nil && user.TokensValidAfter.After(issuedAt) {
		issuedAt = *user.TokensValidAfter
	}
	// The same applies to the global kill switch (REV-4).
	// Cached for a few seconds: a node that hasn't seen a new epoch yet
	// mints tokens SDKs reject (fail closed), and the kill switch revokes
	// every session anyway.
	if epoch, err := s.cachedEpoch(ctx, t.q, app.ProjectID); err != nil {
		return "", 0, fmt.Errorf("service: load revocation epoch: %w", err)
	} else if epoch.After(issuedAt) {
		issuedAt = epoch
	}
	accessExpires := minTime(now.Add(lt.access), session.ExpiresAt)
	roles, perms, err := s.tokenAuthorization(ctx, t, user.ID, session.OrgID)
	if err != nil {
		return "", 0, err
	}
	acr := "aal1"
	if slices.Contains(session.Amr, amrMFA) {
		acr = "aal2"
	}
	// SES-9: the customer's pre_token hook may add claims.
	custom, err := s.preTokenClaims(ctx, t.q, user, app, session, roles, perms)
	if err != nil {
		return "", 0, err
	}
	access, err := s.Tokens.Issue(ctx, accesstoken.Claims{
		Subject: s.subjectFor(app, session, user.ID), Audience: app.ID, SessionID: session.ID,
		IssuedAt: issuedAt, ExpiresAt: accessExpires, AuthTime: session.AuthTime, AMR: session.Amr,
		ACR: acr, OrgID: session.OrgID, Roles: roles, Permissions: perms, ActorID: session.ImpersonatorID,
		ProjectID: session.ProjectID, Scope: strings.Join(session.Scopes, " "), Custom: custom,
	})
	if err != nil {
		return "", 0, err
	}
	return access, int(accessExpires.Sub(now).Seconds()), nil
}

// tokenAuthorization returns the role keys and permissions a token
// carries: global roles plus the role in the active organization (USR-11).
func (s *Service) tokenAuthorization(ctx context.Context, t *txScope, userID uuid.UUID, orgID *uuid.UUID) (roles, perms []string, err error) {
	rows, err := t.q.TokenAuthorization(ctx, dbgen.TokenAuthorizationParams{UserID: userID, OrgID: orgID})
	if err != nil {
		return nil, nil, fmt.Errorf("service: load roles: %w", err)
	}
	for _, r := range rows {
		if !slices.Contains(roles, r.RoleKey) {
			roles = append(roles, r.RoleKey)
		}
		if r.Permission != nil && !slices.Contains(perms, *r.Permission) {
			perms = append(perms, *r.Permission)
		}
	}
	slices.Sort(roles)
	slices.Sort(perms)
	return roles, perms, nil
}

func sessionLive(sess dbgen.Session, now time.Time) bool {
	return sess.RevokedAt == nil && now.Before(sess.ExpiresAt) && now.Before(sess.IdleExpiresAt)
}

func graceKey(tokenID uuid.UUID) string { return "rt:grace:" + tokenID.String() }

func graceAAD(tokenID uuid.UUID) []byte { return []byte("rt:grace:" + tokenID.String()) }

// Refresh rotates a refresh token (SES-3, §6.3).
//
// Presenting a token that was already rotated is treated as theft and
// revokes the whole session, except within a short grace window after the
// rotation, where the same new pair is returned once. That tolerates two
// tabs or a retried request racing each other, and because both parties
// then hold the same token, a real thief is still caught at the next use.
func (s *Service) Refresh(ctx context.Context, meta RequestMeta, raw string) (tokens *Tokens, err error) {
	defer func() {
		result := "success"
		if err != nil {
			result = "failure"
		}
		metrics.Refreshes.WithLabelValues(result).Inc()
	}()
	return s.refresh(ctx, meta, raw)
}

func (s *Service) refresh(ctx context.Context, meta RequestMeta, raw string) (*Tokens, error) {
	if err := s.allowIP(ctx, "refresh", meta, 120); err != nil {
		return nil, err
	}
	tokenID, secretHash, ok := secrettoken.ParseRefresh(raw)
	if !ok {
		return nil, ErrInvalidRefresh
	}

	var out *Tokens
	err := s.inTx(ctx, func(t *txScope) error {
		// Row locks serialise concurrent uses of the same token. The user
		// and the MFA-policy check come in the same round trip.
		bundle, err := t.q.GetRefreshBundle(ctx, tokenID)
		if notFound(err) {
			return ErrInvalidRefresh
		} else if err != nil {
			return fmt.Errorf("service: load refresh token: %w", err)
		}
		rt, session, user := bundle.RefreshToken, bundle.Session, bundle.User
		if !secrettoken.Equal(rt.TokenHash, secretHash) {
			return ErrInvalidRefresh
		}
		ctx := t.enter(ctx, session.ProjectID)
		now := s.now()
		if !sessionLive(session, now) {
			return ErrInvalidRefresh
		}

		if rt.RotatedAt != nil {
			if now.Sub(*rt.RotatedAt) <= s.Config.Security.RefreshGrace {
				if replay := s.takeGraceReplay(ctx, rt.ID); replay != nil {
					out = replay
					return nil
				}
				// Benign race that we cannot replay: fail without revoking.
				return ErrInvalidRefresh
			}
			if err := s.revokeSessionTx(ctx, t, meta, session.ID, ReasonTokenReuse, systemActor); err != nil {
				return err
			}
			metrics.TokenReuse.Inc()
			s.Logger.WarnContext(ctx, "refresh token reuse detected; session revoked",
				slog.String("session_id", session.ID.String()), slog.String("user_id", session.UserID.String()))
			return commitAnyway(ErrInvalidRefresh)
		}
		if !now.Before(rt.ExpiresAt) {
			return ErrInvalidRefresh
		}

		if user.Status != "active" {
			return ErrInvalidRefresh
		}
		app, err := s.cachedApp(ctx, t.q, session.AppID)
		if err != nil {
			return fmt.Errorf("service: load app: %w", err)
		}
		// A suspended workspace's users can't refresh (cached: no round trip).
		if err := s.checkProjectActive(ctx, t.q, session.ProjectID); err != nil {
			return err
		}
		// AUTH-11: a policy that now applies (a new role, an organization
		// joined, the app's setting) ends sessions that are not two-step
		// verified. Support sessions are the operator's, not the user's.
		if session.ImpersonatorID == nil && !slices.Contains(session.Amr, amrMFA) {
			if app.MfaPolicy == MFAPolicyRequired || bundle.RequiresMfa {
				if err := s.revokeSessionTx(ctx, t, meta, session.ID, ReasonPolicy, systemActor); err != nil {
					return err
				}
				return commitAnyway(ErrMFAPolicy)
			}
		}

		if now.Sub(session.LastActiveAt) >= sessionTouchInterval {
			idle := minTime(now.Add(s.lifetimesFor(ctx, app).idle), session.ExpiresAt)
			ip, location := session.Ip, session.Geo
			if meta.IP.IsValid() {
				ip, location = meta.ipPtr(), s.geoJSON(meta)
			}
			if err := t.q.TouchSession(ctx, dbgen.TouchSessionParams{ID: session.ID, Now: now, IdleExpiresAt: idle, Ip: ip, Geo: location}); err != nil {
				return fmt.Errorf("service: touch session: %w", err)
			}
			if !dateOnly(session.LastActiveAt.UTC()).Equal(dateOnly(now.UTC())) {
				// After commit: a failed write must not undo the refresh.
				t.onCommit(func(ctx context.Context) { s.markActive(ctx, session.ProjectID, user.ID, now) })
			}
		}
		if session.OrgID != nil {
			// Removed from the organization since: carry on without it.
			if _, err := t.q.GetMembership(ctx, dbgen.GetMembershipParams{ProjectID: mustProject(ctx), OrgID: *session.OrgID, UserID: user.ID}); notFound(err) {
				if session, err = t.q.SetSessionOrg(ctx, dbgen.SetSessionOrgParams{ID: session.ID}); err != nil {
					return fmt.Errorf("service: clear session org: %w", err)
				}
			} else if err != nil {
				return fmt.Errorf("service: load membership: %w", err)
			}
		}
		out, err = s.issueTokens(ctx, t, user, app, session, rt.FamilyID, &rt.ID)
		if err != nil {
			return err
		}
		// Stored before commit: if the commit fails the entry points at a
		// token that does not exist, which is harmless.
		s.storeGraceReplay(ctx, rt.ID, out)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// storeGraceReplay keeps the just-issued pair, encrypted, for the grace
// window. Best-effort: without Redis a racing retry simply fails.
func (s *Service) storeGraceReplay(ctx context.Context, oldTokenID uuid.UUID, tokens *Tokens) {
	grace := s.Config.Security.RefreshGrace
	if s.Redis == nil || grace <= 0 {
		return
	}
	raw, err := json.Marshal(tokens) //nolint:gosec // sealed below before it is stored
	if err != nil {
		return
	}
	sealed, err := s.Sealer.Seal(ctx, raw, graceAAD(oldTokenID))
	if err != nil {
		return
	}
	if err := s.Redis.Set(ctx, graceKey(oldTokenID), sealed, grace).Err(); err != nil {
		s.Logger.DebugContext(ctx, "refresh grace entry not stored", slog.Any("err", err))
	}
}

// takeGraceReplay returns the stored pair at most once.
func (s *Service) takeGraceReplay(ctx context.Context, oldTokenID uuid.UUID) *Tokens {
	if s.Redis == nil {
		return nil
	}
	sealed, err := s.Redis.GetDel(ctx, graceKey(oldTokenID)).Bytes()
	if err != nil {
		return nil
	}
	raw, err := s.Sealer.Open(ctx, sealed, graceAAD(oldTokenID))
	if err != nil {
		return nil
	}
	var tokens Tokens
	if json.Unmarshal(raw, &tokens) != nil {
		return nil
	}
	return &tokens
}

// revokeSessionTx revokes one session. It reports ErrNotFound when the
// session does not exist; revoking an already-revoked session is a no-op.
func (s *Service) revokeSessionTx(ctx context.Context, t *txScope, meta RequestMeta, sid uuid.UUID, reason string, actor Actor) error {
	now := s.now()
	session, err := t.q.RevokeSession(ctx, dbgen.RevokeSessionParams{ProjectID: mustProject(ctx), ID: sid, Now: &now, Reason: &reason})
	if notFound(err) {
		if _, err := t.q.GetProjectSession(ctx, dbgen.GetProjectSessionParams{ID: sid, ProjectID: mustProject(ctx)}); notFound(err) {
			return ErrNotFound
		} else if err != nil {
			return fmt.Errorf("service: load session: %w", err)
		}
		return nil // already revoked
	} else if err != nil {
		return fmt.Errorf("service: revoke session: %w", err)
	}
	t.emit(ctx, EventSessionRevoked, sessionPayload(session.ID, session.UserID, &session.AppID, reason))
	t.onCommit(func(context.Context) { metrics.Revocations.WithLabelValues(reason).Inc() })
	t.onCommit(func(ctx context.Context) {
		s.Hub.Publish(ctx, revocation.Event{Type: revocation.TypeSession, ID: session.ID, At: now, Reason: reason, Project: session.ProjectID})
		s.audit(ctx, meta, auditEntry{Actor: actor, Action: "session.revoked", TargetType: "session", TargetID: session.ID.String(),
			Details: map[string]any{"reason": reason, "user_id": session.UserID}})
	})
	return nil
}

// revokeUserSessionsTx revokes every session of a user, optionally sparing
// one (REV-2).
//
// Revoking all of them also moves the user's tokens_valid_after forward, so
// SDKs reject every outstanding access token without the server having to
// enumerate session IDs (§6.4). When one session is spared that shortcut
// would kill it too, so each revoked session is published individually.
func (s *Service) revokeUserSessionsTx(ctx context.Context, t *txScope, meta RequestMeta, userID uuid.UUID, except *uuid.UUID, reason string, actor Actor) error {
	now := s.now()
	ids, err := t.q.RevokeUserSessions(ctx, dbgen.RevokeUserSessionsParams{UserID: userID, Now: &now, Reason: &reason, ExceptID: except})
	if err != nil {
		return fmt.Errorf("service: revoke user sessions: %w", err)
	}
	var events []revocation.Event
	if except == nil {
		// Whole seconds, rounded up: JWT iat has one-second resolution.
		validAfter := now.Truncate(time.Second).Add(time.Second)
		if err := t.q.SetUserTokensValidAfter(ctx, dbgen.SetUserTokensValidAfterParams{ID: userID, TokensValidAfter: &validAfter}); err != nil {
			return fmt.Errorf("service: set tokens_valid_after: %w", err)
		}
		events = append(events, revocation.Event{Type: revocation.TypeUser, ID: userID, At: validAfter, Reason: reason, Project: mustProject(ctx)})
	} else {
		for _, id := range ids {
			events = append(events, revocation.Event{Type: revocation.TypeSession, ID: id, At: now, Reason: reason, Project: mustProject(ctx)})
		}
	}
	for _, id := range ids {
		t.emit(ctx, EventSessionRevoked, sessionPayload(id, userID, nil, reason))
	}
	t.onCommit(func(context.Context) { metrics.Revocations.WithLabelValues(reason).Add(float64(len(ids))) })
	t.onCommit(func(ctx context.Context) {
		for _, ev := range events {
			s.Hub.Publish(ctx, ev)
		}
		s.audit(ctx, meta, auditEntry{Actor: actor, Action: "session.revoked_all", TargetType: "user", TargetID: userID.String(),
			Details: map[string]any{"reason": reason, "count": len(ids), "kept_current": except != nil}})
	})
	return nil
}

// Principal is an authenticated end user and the session they are using.
type Principal struct {
	User    dbgen.User
	Session dbgen.Session
}

// HasMFA reports whether the session was authenticated with a second factor.
func (p *Principal) HasMFA() bool { return slices.Contains(p.Session.Amr, amrMFA) }

// recentAuthWindow is how fresh authentication must be for sensitive
// actions; POST /v1/me/reauthenticate renews it (AUTH-12).
const recentAuthWindow = 10 * time.Minute

// Authenticate validates an access token and loads its user and session.
// Unlike SDKs, the server always checks the session in PostgreSQL, so a
// revoked session stops working here immediately.
func (s *Service) Authenticate(ctx context.Context, bearer string) (*Principal, error) {
	claims, err := s.Tokens.Verify(ctx, bearer)
	if errors.Is(err, accesstoken.ErrInvalid) {
		return nil, ErrUnauthenticated
	} else if err != nil {
		return nil, err
	}
	session, err := s.q.GetSession(ctx, claims.SessionID)
	if notFound(err) {
		return nil, ErrUnauthenticated
	} else if err != nil {
		return nil, fmt.Errorf("service: load session: %w", err)
	}
	now := s.now()
	if !sessionLive(session, now) || !s.subjectMatches(session, claims.Subject) || session.AppID != claims.Audience {
		return nil, ErrUnauthenticated
	}
	if claims.ProjectID != uuid.Nil && claims.ProjectID != session.ProjectID {
		return nil, ErrUnauthenticated
	}
	if err := s.checkProjectActive(ctx, s.q, session.ProjectID); err != nil {
		return nil, err
	}
	user, err := s.q.GetUser(ctx, dbgen.GetUserParams{ID: session.UserID, ProjectID: session.ProjectID})
	if notFound(err) {
		return nil, ErrUnauthenticated
	} else if err != nil {
		return nil, fmt.Errorf("service: load user: %w", err)
	}
	if user.Status != "active" {
		return nil, ErrUnauthenticated
	}
	if user.TokensValidAfter != nil && claims.IssuedAt.Before(*user.TokensValidAfter) {
		return nil, ErrUnauthenticated
	}
	if epoch, err := s.q.LatestRevocationEpoch(ctx, session.ProjectID); err == nil && claims.IssuedAt.Before(epoch) {
		return nil, ErrUnauthenticated
	} else if err != nil && !notFound(err) {
		return nil, fmt.Errorf("service: load revocation epoch: %w", err)
	}
	return &Principal{User: user, Session: session}, nil
}

// SignOut revokes the session identified by an access token or, failing
// that, a refresh token. It is idempotent and never reports whether the
// credentials were valid.
func (s *Service) SignOut(ctx context.Context, meta RequestMeta, bearer, refresh string) error {
	var sid, userID, project uuid.UUID
	if p, err := s.Authenticate(ctx, bearer); err == nil {
		sid, userID, project = p.Session.ID, p.User.ID, p.Session.ProjectID
	} else if tokenID, hash, ok := secrettoken.ParseRefresh(refresh); ok {
		err := s.inTx(ctx, func(t *txScope) error {
			rt, err := t.q.GetRefreshTokenForUpdate(ctx, tokenID)
			if err != nil || !secrettoken.Equal(rt.TokenHash, hash) {
				return nil //nolint:nilerr // unknown token: nothing to revoke
			}
			session, err := t.q.GetSession(ctx, rt.SessionID)
			if err != nil {
				return nil //nolint:nilerr // session already gone
			}
			sid, userID, project = session.ID, session.UserID, session.ProjectID
			return nil
		})
		if err != nil {
			return err
		}
	}
	if sid == uuid.Nil {
		return nil
	}
	ctx = WithProject(ctx, project)
	return s.inTx(ctx, func(t *txScope) error {
		return s.revokeSessionTx(ctx, t, meta, sid, ReasonUserLogout, userActor(userID))
	})
}

// ListSessions returns the user's active sessions, newest activity first.
func (s *Service) ListSessions(ctx context.Context, userID uuid.UUID) ([]dbgen.Session, error) {
	sessions, err := s.q.ListActiveSessionsByUser(ctx, dbgen.ListActiveSessionsByUserParams{UserID: userID, Now: s.now()})
	if err != nil {
		return nil, fmt.Errorf("service: list sessions: %w", err)
	}
	return sessions, nil
}

// RevokeOwnSession signs out one of the caller's own devices (REV-1).
func (s *Service) RevokeOwnSession(ctx context.Context, meta RequestMeta, p *Principal, sid uuid.UUID) error {
	return s.inTx(ctx, func(t *txScope) error {
		session, err := t.q.GetSession(ctx, sid)
		// Someone else's session looks exactly like a missing one.
		if notFound(err) || (err == nil && session.UserID != p.User.ID) {
			return ErrNotFound
		} else if err != nil {
			return fmt.Errorf("service: load session: %w", err)
		}
		return s.revokeSessionTx(ctx, t, meta, sid, ReasonUserLogout, userActor(p.User.ID))
	})
}

// RevokeOwnSessions signs the caller out everywhere, or everywhere else.
func (s *Service) RevokeOwnSessions(ctx context.Context, meta RequestMeta, p *Principal, keepCurrent bool) error {
	return s.inTx(ctx, func(t *txScope) error {
		var except *uuid.UUID
		if keepCurrent {
			except = &p.Session.ID
		}
		return s.revokeUserSessionsTx(ctx, t, meta, p.User.ID, except, ReasonUserLogout, userActor(p.User.ID))
	})
}

// RevocationsSince implements revocation.Source from PostgreSQL, the source
// of truth (§6.6), across every project. Each event names its project.
func (s *Service) RevocationsSince(ctx context.Context, since time.Time) ([]revocation.Event, error) {
	return s.revocationsSince(ctx, nil, since)
}

// ProjectRevocationsSince is the revocation snapshot for SDKs of the
// context's project: its own revocations plus instance-wide ones.
func (s *Service) ProjectRevocationsSince(ctx context.Context, since time.Time) ([]revocation.Event, error) {
	project, err := projectOf(ctx)
	if err != nil {
		return nil, err
	}
	return s.revocationsSince(ctx, &project, since)
}

func (s *Service) revocationsSince(ctx context.Context, project *uuid.UUID, since time.Time) ([]revocation.Event, error) {
	sessions, err := s.q.ListSessionRevocationsSince(ctx, dbgen.ListSessionRevocationsSinceParams{ProjectID: project, Since: &since})
	if err != nil {
		return nil, fmt.Errorf("service: list session revocations: %w", err)
	}
	users, err := s.q.ListUserRevocationsSince(ctx, dbgen.ListUserRevocationsSinceParams{ProjectID: project, Since: &since})
	if err != nil {
		return nil, fmt.Errorf("service: list user revocations: %w", err)
	}
	events := make([]revocation.Event, 0, len(sessions)+len(users))
	for _, r := range sessions {
		ev := revocation.Event{Type: revocation.TypeSession, ID: r.ID, At: *r.RevokedAt, Project: r.ProjectID}
		if r.RevokedReason != nil {
			ev.Reason = *r.RevokedReason
		}
		events = append(events, ev)
	}
	for _, r := range users {
		events = append(events, revocation.Event{Type: revocation.TypeUser, ID: r.ID, At: *r.TokensValidAfter, Project: r.ProjectID})
	}
	if project != nil {
		// One project: the latest epoch that applies to it, its own or the
		// instance's.
		epoch, err := s.q.LatestRevocationEpoch(ctx, *project)
		if err != nil {
			return nil, fmt.Errorf("service: load revocation epoch: %w", err)
		}
		if !epoch.Before(since) {
			events = append(events, revocation.Event{Type: revocation.TypeGlobal, At: epoch, Project: *project})
		}
	} else {
		epochs, err := s.q.ListRevocationEpochsSince(ctx, since)
		if err != nil {
			return nil, fmt.Errorf("service: list revocation epochs: %w", err)
		}
		for _, e := range epochs {
			ev := revocation.Event{Type: revocation.TypeGlobal, At: e.ValidAfter}
			if e.ProjectID != nil {
				ev.Project = *e.ProjectID
			}
			events = append(events, ev)
		}
	}
	revokedKeys, err := s.Keys.RevokedSince(ctx, since)
	if err != nil {
		return nil, err
	}
	for _, k := range revokedKeys {
		events = append(events, revocation.Event{Type: revocation.TypeKey, Kid: k.Kid, At: *k.RevokedAt})
	}
	return events, nil
}

// RevocationWindow is how far back a snapshot must reach: one access-token
// lifetime (the longest any app may configure) plus clock skew.
func (s *Service) RevocationWindow() time.Duration { return time.Hour + 2*time.Minute }

// deviceLabel turns a User-Agent into something a person recognises in a
// session list, e.g. "Chrome on macOS".
func deviceLabel(ua string) string {
	if ua == "" {
		return ""
	}
	has := func(s string) bool { return strings.Contains(ua, s) }
	var browser, os string
	switch {
	case has("Edg/"), has("EdgA/"), has("EdgiOS/"):
		browser = "Edge"
	case has("OPR/"), has("Opera"):
		browser = "Opera"
	case has("Firefox/"), has("FxiOS/"):
		browser = "Firefox"
	case has("Chrome/"), has("CriOS/"):
		browser = "Chrome"
	case has("Safari/") && has("Version/"):
		browser = "Safari"
	case has("okhttp"), has("Go-http-client"), has("curl/"), has("python-requests"), has("node"):
		browser = "API client"
	}
	switch {
	case has("iPhone"), has("iPad"):
		os = "iOS"
	case has("Android"):
		os = "Android"
	case has("Windows"):
		os = "Windows"
	case has("Mac OS X"), has("Macintosh"):
		os = "macOS"
	case has("CrOS"):
		os = "ChromeOS"
	case has("Linux"):
		os = "Linux"
	}
	switch {
	case browser != "" && os != "":
		return browser + " on " + os
	case browser != "":
		return browser
	case os != "":
		return os
	}
	return "Unknown device"
}

// publishSessionRevoked announces one revocation to the context's project.
func (s *Service) publishSessionRevoked(ctx context.Context, sid uuid.UUID, at time.Time, reason string) {
	s.Hub.Publish(ctx, revocation.Event{Type: revocation.TypeSession, ID: sid, At: at, Reason: reason, Project: mustProject(ctx)})
}

// publishSessionRevocations announces many revocations in one project.
func (s *Service) publishSessionRevocations(ctx context.Context, project uuid.UUID, ids []uuid.UUID, reason string) {
	at := s.now()
	for _, id := range ids {
		s.Hub.Publish(ctx, revocation.Event{Type: revocation.TypeSession, ID: id, At: at, Reason: reason, Project: project})
	}
}

// signInMethod names the first factor for metrics.
func signInMethod(amr []string) string {
	switch {
	case len(amr) == 0:
		return "unknown"
	case amr[0] == amrPassword:
		return "password"
	case amr[0] == amrEmail:
		return "magic_link"
	case amr[0] == amrHardwareKey:
		return "passkey"
	case amr[0] == amrFederated:
		return "social"
	case amr[0] == amrImpersonation:
		return "impersonation"
	}
	return amr[0]
}

// errSessionLimit refuses a sign-in under the deny policy (SES-10).
var errSessionLimit = newError(http.StatusConflict, "session_limit_reached",
	"You’re signed in on too many devices. Sign out of one of them, then try again.")

// enforceSessionLimit makes room for one more session of user in app, or
// refuses it (SES-10). Locking the user's row serialises their sign-ins, so
// two at once cannot both slip under the limit.
func (s *Service) enforceSessionLimit(ctx context.Context, t *txScope, meta RequestMeta, user dbgen.User, app dbgen.App) error {
	// The app's own limit, then the project's across all its apps.
	var projectLimit *projectConf
	if pc := s.projectConf(ctx, app.ProjectID); pc != nil && pc.settings.MaxSessions != nil {
		projectLimit = pc
	}
	if app.MaxSessions == nil && projectLimit == nil {
		return nil
	}
	if _, err := t.q.GetUserForUpdate(ctx, dbgen.GetUserForUpdateParams{ID: user.ID, ProjectID: app.ProjectID}); err != nil {
		return fmt.Errorf("service: lock user: %w", err)
	}
	if app.MaxSessions != nil {
		live, err := t.q.ListLiveSessionsForLimit(ctx, dbgen.ListLiveSessionsForLimitParams{UserID: user.ID, AppID: app.ID, Now: s.now()})
		if err != nil {
			return fmt.Errorf("service: count sessions: %w", err)
		}
		if err := s.applySessionLimit(ctx, t, meta, user, app, live, int(*app.MaxSessions), app.SessionLimitPolicy, "app"); err != nil {
			return err
		}
	}
	if projectLimit != nil {
		live, err := t.q.ListLiveProjectSessionsForLimit(ctx, dbgen.ListLiveProjectSessionsForLimitParams{UserID: user.ID, ProjectID: app.ProjectID, Now: s.now()})
		if err != nil {
			return fmt.Errorf("service: count sessions: %w", err)
		}
		policy := "evict_oldest"
		if p := projectLimit.settings.SessionLimitPolicy; p != nil {
			policy = *p
		}
		// Sessions this sign-in already evicted under the app's limit are
		// gone from the list (revoked in this transaction).
		return s.applySessionLimit(ctx, t, meta, user, app, live, *projectLimit.settings.MaxSessions, policy, "project")
	}
	return nil
}

// applySessionLimit makes room for one more session among live, or
// refuses the sign-in, as policy says.
func (s *Service) applySessionLimit(ctx context.Context, t *txScope, meta RequestMeta, user dbgen.User, app dbgen.App, live []uuid.UUID, limit int, policy, scope string) error {
	if len(live) < limit {
		return nil
	}
	if policy == "deny" {
		// The sign-in rolls back; the refusal is still recorded.
		t.onFinish(func(ctx context.Context) {
			s.audit(ctx, meta, auditEntry{Actor: userActor(user.ID), Action: "session.limit_reached", TargetType: "user",
				TargetID: user.ID.String(), Result: resultDenied, Details: map[string]any{"app_id": app.ID, "limit": limit, "scope": scope}})
		})
		return errSessionLimit
	}
	for _, sid := range live[:len(live)-limit+1] {
		if err := s.revokeSessionTx(ctx, t, meta, sid, ReasonPolicy, systemActor); err != nil {
			return err
		}
		evicted := sid
		t.onCommit(func(ctx context.Context) {
			s.audit(ctx, meta, auditEntry{Actor: systemActor, Action: "session.evicted", TargetType: "session", TargetID: evicted.String(),
				Details: map[string]any{"reason": "session_limit", "app_id": app.ID, "limit": limit, "scope": scope}})
		})
	}
	return nil
}
