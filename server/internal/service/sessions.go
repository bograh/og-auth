package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/og-auth/og-auth/server/internal/accesstoken"
	"github.com/og-auth/og-auth/server/internal/db/dbgen"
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

func (s *Service) lifetimesFor(app dbgen.App) lifetimes {
	t := s.Config.Tokens
	lt := lifetimes{access: t.AccessTTL, refresh: t.RefreshTTL, absolute: t.SessionAbsoluteTTL, idle: t.SessionIdleTTL}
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
	lt := s.lifetimesFor(app)
	expires := now.Add(lt.absolute)
	session, err := t.q.CreateSession(ctx, dbgen.CreateSessionParams{
		ID: newID(), UserID: user.ID, AppID: app.ID, Amr: amr,
		Ip: meta.ipPtr(), UserAgent: meta.uaPtr(), DeviceLabel: strPtr(deviceLabel(meta.UserAgent)),
		Now: now, ExpiresAt: expires, IdleExpiresAt: minTime(now.Add(lt.idle), expires),
	})
	if err != nil {
		return nil, fmt.Errorf("service: create session: %w", err)
	}
	tokens, err := s.issueTokens(ctx, t, user, app, session, newID(), nil)
	if err != nil {
		return nil, err
	}
	t.onCommit(func(ctx context.Context) {
		s.audit(ctx, meta, auditEntry{Actor: userActor(user.ID), Action: "session.created", TargetType: "session",
			TargetID: session.ID.String(), Details: map[string]any{"app_id": app.ID, "amr": amr}})
	})
	return tokens, nil
}

// issueTokens stores a new refresh token in family and signs an access token.
func (s *Service) issueTokens(ctx context.Context, t *txScope, user dbgen.User, app dbgen.App, session dbgen.Session, family uuid.UUID, parent *uuid.UUID) (*Tokens, error) {
	now := s.now()
	lt := s.lifetimesFor(app)

	refreshID := newID()
	refresh, hash := secrettoken.NewRefresh(refreshID)
	refreshExpires := minTime(now.Add(lt.refresh), session.ExpiresAt)
	if err := t.q.CreateRefreshToken(ctx, dbgen.CreateRefreshTokenParams{
		ID: refreshID, SessionID: session.ID, FamilyID: family, TokenHash: hash,
		ParentID: parent, ExpiresAt: refreshExpires, Now: now,
	}); err != nil {
		return nil, fmt.Errorf("service: store refresh token: %w", err)
	}

	// After "revoke all sessions", SDKs reject tokens issued before
	// tokens_valid_after. That instant is rounded up to a whole second, so a
	// token minted in the same second must carry it as iat to stay valid.
	issuedAt := now
	if user.TokensValidAfter != nil && user.TokensValidAfter.After(issuedAt) {
		issuedAt = *user.TokensValidAfter
	}
	accessExpires := minTime(now.Add(lt.access), session.ExpiresAt)
	access, err := s.Tokens.Issue(ctx, accesstoken.Claims{
		Subject: user.ID, Audience: app.ID, SessionID: session.ID,
		IssuedAt: issuedAt, ExpiresAt: accessExpires, AuthTime: session.CreatedAt, AMR: session.Amr,
	})
	if err != nil {
		return nil, err
	}
	return &Tokens{
		AccessToken: access, ExpiresIn: int(accessExpires.Sub(now).Seconds()), RefreshToken: refresh,
		SessionID: session.ID, RefreshExpiresAt: refreshExpires, CookieMode: cookieMode(app),
	}, nil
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
func (s *Service) Refresh(ctx context.Context, meta RequestMeta, raw string) (*Tokens, error) {
	if err := s.allowIP(ctx, "refresh", meta, 120); err != nil {
		return nil, err
	}
	tokenID, secretHash, ok := secrettoken.ParseRefresh(raw)
	if !ok {
		return nil, ErrInvalidRefresh
	}

	var out *Tokens
	err := s.inTx(ctx, func(t *txScope) error {
		// Row locks serialise concurrent uses of the same token.
		rt, err := t.q.GetRefreshTokenForUpdate(ctx, tokenID)
		if notFound(err) {
			return ErrInvalidRefresh
		} else if err != nil {
			return fmt.Errorf("service: load refresh token: %w", err)
		}
		if !secrettoken.Equal(rt.TokenHash, secretHash) {
			return ErrInvalidRefresh
		}
		session, err := t.q.GetSessionForUpdate(ctx, rt.SessionID)
		if err != nil {
			return fmt.Errorf("service: load session: %w", err)
		}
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
			s.Logger.WarnContext(ctx, "refresh token reuse detected; session revoked",
				slog.String("session_id", session.ID.String()), slog.String("user_id", session.UserID.String()))
			return commitAnyway(ErrInvalidRefresh)
		}
		if !now.Before(rt.ExpiresAt) {
			return ErrInvalidRefresh
		}

		user, err := t.q.GetUser(ctx, session.UserID)
		if err != nil {
			return fmt.Errorf("service: load user: %w", err)
		}
		if user.Status != "active" {
			return ErrInvalidRefresh
		}
		app, err := t.q.GetApp(ctx, session.AppID)
		if err != nil {
			return fmt.Errorf("service: load app: %w", err)
		}

		if err := t.q.MarkRefreshTokenRotated(ctx, dbgen.MarkRefreshTokenRotatedParams{ID: rt.ID, Now: &now}); err != nil {
			return fmt.Errorf("service: rotate refresh token: %w", err)
		}
		if now.Sub(session.LastActiveAt) >= sessionTouchInterval {
			idle := minTime(now.Add(s.lifetimesFor(app).idle), session.ExpiresAt)
			ip := session.Ip
			if meta.IP.IsValid() {
				ip = meta.ipPtr()
			}
			if err := t.q.TouchSession(ctx, dbgen.TouchSessionParams{ID: session.ID, Now: now, IdleExpiresAt: idle, Ip: ip}); err != nil {
				return fmt.Errorf("service: touch session: %w", err)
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
	session, err := t.q.RevokeSession(ctx, dbgen.RevokeSessionParams{ID: sid, Now: &now, Reason: &reason})
	if notFound(err) {
		if _, err := t.q.GetSession(ctx, sid); notFound(err) {
			return ErrNotFound
		} else if err != nil {
			return fmt.Errorf("service: load session: %w", err)
		}
		return nil // already revoked
	} else if err != nil {
		return fmt.Errorf("service: revoke session: %w", err)
	}
	t.onCommit(func(ctx context.Context) {
		s.Hub.Publish(ctx, revocation.Event{Type: revocation.TypeSession, ID: session.ID, At: now, Reason: reason})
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
		events = append(events, revocation.Event{Type: revocation.TypeUser, ID: userID, At: validAfter, Reason: reason})
	} else {
		for _, id := range ids {
			events = append(events, revocation.Event{Type: revocation.TypeSession, ID: id, At: now, Reason: reason})
		}
	}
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

// recentAuthWindow is how fresh a sign-in must be for sensitive actions.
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
	if !sessionLive(session, now) || session.UserID != claims.Subject || session.AppID != claims.Audience {
		return nil, ErrUnauthenticated
	}
	user, err := s.q.GetUser(ctx, session.UserID)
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
	return &Principal{User: user, Session: session}, nil
}

// SignOut revokes the session identified by an access token or, failing
// that, a refresh token. It is idempotent and never reports whether the
// credentials were valid.
func (s *Service) SignOut(ctx context.Context, meta RequestMeta, bearer, refresh string) error {
	var sid uuid.UUID
	var userID uuid.UUID
	if p, err := s.Authenticate(ctx, bearer); err == nil {
		sid, userID = p.Session.ID, p.User.ID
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
			sid, userID = session.ID, session.UserID
			return nil
		})
		if err != nil {
			return err
		}
	}
	if sid == uuid.Nil {
		return nil
	}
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
// of truth (§6.6).
func (s *Service) RevocationsSince(ctx context.Context, since time.Time) ([]revocation.Event, error) {
	sessions, err := s.q.ListSessionRevocationsSince(ctx, &since)
	if err != nil {
		return nil, fmt.Errorf("service: list session revocations: %w", err)
	}
	users, err := s.q.ListUserRevocationsSince(ctx, &since)
	if err != nil {
		return nil, fmt.Errorf("service: list user revocations: %w", err)
	}
	events := make([]revocation.Event, 0, len(sessions)+len(users))
	for _, r := range sessions {
		ev := revocation.Event{Type: revocation.TypeSession, ID: r.ID, At: *r.RevokedAt}
		if r.RevokedReason != nil {
			ev.Reason = *r.RevokedReason
		}
		events = append(events, ev)
	}
	for _, r := range users {
		events = append(events, revocation.Event{Type: revocation.TypeUser, ID: r.ID, At: *r.TokensValidAfter})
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

func (s *Service) publishSessionRevoked(ctx context.Context, sid uuid.UUID, at time.Time, reason string) {
	s.Hub.Publish(ctx, revocation.Event{Type: revocation.TypeSession, ID: sid, At: at, Reason: reason})
}
