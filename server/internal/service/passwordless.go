package service

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/og-auth/og-auth/server/internal/db/dbgen"
	ogmail "github.com/og-auth/og-auth/server/internal/mail"
	"github.com/og-auth/og-auth/server/internal/secrettoken"
)

const (
	amrEmail          = "email"
	providerEmail     = "email"
	stepUpPassword    = "password"
	stepUpTOTP        = "totp"
	stepUpRecoveryKey = "recovery_code"
)

// RequestMagicLink emails a single-use sign-in link (AUTH-4). It always
// returns nil for a well-formed request, whether or not the address has an
// account (SEC-5); for a new address the link signs the person up.
func (s *Service) RequestMagicLink(ctx context.Context, meta RequestMeta, appID uuid.UUID, rawEmail string) error {
	if err := s.allowIP(ctx, "magic", meta, 10); err != nil {
		return err
	}
	email, ok := normalizeEmail(rawEmail)
	if !ok {
		return validationError(FieldError{Field: "email", Message: "Enter a valid email address."})
	}
	ctx, app, err := s.enterApp(ctx, appID)
	if err != nil {
		return err
	}
	if err := s.refuseIfSSOEnforced(ctx, meta, app.ProjectID, email); err != nil {
		return err
	}
	if err := s.allow(ctx, "magic:acct", acctKey(ctx, email), 3, 10*time.Minute); err != nil {
		return nil //nolint:nilerr // do not reveal per-address throttling
	}
	s.background(ctx, "magic link email", func(ctx context.Context) error {
		return s.inTx(ctx, func(t *txScope) error {
			var userID *uuid.UUID
			user, err := t.q.GetLiveUserByEmail(ctx, dbgen.GetLiveUserByEmailParams{Email: email, ProjectID: mustProject(ctx)})
			switch {
			case err == nil && (user.Status == statusDisabled || user.Status == statusLocked):
				return nil
			case err == nil:
				userID = &user.ID
			case !notFound(err):
				return err
			}
			now := s.now()
			if userID != nil {
				if err := t.q.ConsumeUserVerificationTokens(ctx, dbgen.ConsumeUserVerificationTokensParams{UserID: userID, Purpose: purposeMagicLink, Now: &now}); err != nil {
					return err
				}
			}
			token, hash := secrettoken.NewOpaque()
			if err := t.q.CreateVerificationToken(ctx, dbgen.CreateVerificationTokenParams{ProjectID: mustProject(ctx),
				ID: newID(), UserID: userID, Purpose: purposeMagicLink, TokenHash: hash, Email: &email,
				ExpiresAt: now.Add(magicLinkTTL), Now: now,
			}); err != nil {
				return err
			}
			data := actionLink(app, "magic_link", token)
			data.ExpiresIn = "15 minutes"
			return s.Email.EnqueueEmail(ctx, t.tx, email, ogmail.KindMagicLink, data)
		})
	})
	return nil
}

// SignInMagicLink consumes a magic link and signs the person in, or up.
//
// Following the link proves control of the address. If the account was
// never verified, any password on it was set by someone who had not proven
// that, so it is removed: otherwise whoever registered the address first
// could keep a way in (account pre-hijacking).
func (s *Service) SignInMagicLink(ctx context.Context, meta RequestMeta, appID uuid.UUID, raw string) (*SignInResult, error) {
	if err := s.allowIP(ctx, "magic:verify", meta, 30); err != nil {
		return nil, err
	}
	ctx, app, err := s.enterApp(ctx, appID)
	if err != nil {
		return nil, err
	}
	var user dbgen.User
	err = s.inTx(ctx, func(t *txScope) error {
		vt, err := s.consumeToken(ctx, t.q, raw, purposeMagicLink)
		if err != nil {
			return err
		}
		// A link only signs in to apps of the project that sent it.
		if vt.ProjectID != app.ProjectID {
			return ErrInvalidToken
		}
		if vt.Email == nil {
			return ErrInvalidToken
		}
		user, err = s.signInByEmailProof(ctx, t, meta, app, *vt.Email, vt.UserID, "magic_link")
		if err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.Limiter.Reset(ctx, user.ID.String())
	return s.completeFirstFactor(ctx, meta, user, app, []string{amrEmail})
}

// ReauthInput proves the user is present again, for step-up (AUTH-12).
type ReauthInput struct {
	Method   string // "password", "totp" or "recovery_code"
	Password string
	Code     string
}

var errReauthFailed = newError(http.StatusUnauthorized, "reauthentication_failed", "That didn't match. Try again.")

// Reauthenticate renews the session's auth_time, and upgrades its
// assurance to two-factor when a second factor is used. It returns fresh
// tokens carrying the new auth_time, amr and acr.
func (s *Service) Reauthenticate(ctx context.Context, meta RequestMeta, p *Principal, in ReauthInput) (*Tokens, error) {
	if err := s.allow(ctx, "reauth", p.User.ID.String(), 5, time.Minute); err != nil {
		return nil, err
	}
	if p.Session.ImpersonatorID != nil {
		return nil, newError(http.StatusForbidden, "impersonation_restricted", "This can't be done while impersonating a user.")
	}
	var method string
	var tokens *Tokens
	err := s.inTx(ctx, func(t *txScope) error {
		switch in.Method {
		case stepUpPassword:
			if err := s.verifyCurrentPassword(ctx, t.q, p, in.Password); err != nil {
				var se *Error
				if asError(err, &se) && se.Status == http.StatusUnprocessableEntity {
					return errReauthFailed
				}
				return err
			}
			method = amrPassword
		case stepUpTOTP, stepUpRecoveryKey:
			ok, err := s.checkSecondFactor(ctx, t, p.User.ID, in.Method, in.Code)
			if err != nil {
				return err
			}
			if !ok {
				return errReauthFailed
			}
			method = amrOTP
		default:
			return validationError(FieldError{Field: "method", Message: "Must be password, totp or recovery_code."})
		}
		amr := slices.Clone(p.Session.Amr)
		add := []string{method}
		if method == amrOTP {
			add = append(add, amrMFA)
		}
		for _, m := range add {
			if !slices.Contains(amr, m) {
				amr = append(amr, m)
			}
		}
		session, err := t.q.StepUpSession(ctx, dbgen.StepUpSessionParams{ID: p.Session.ID, AuthTime: s.now(), Amr: amr})
		if err != nil {
			return fmt.Errorf("service: step up session: %w", err)
		}
		app, err := t.q.GetApp(ctx, session.AppID)
		if err != nil {
			return fmt.Errorf("service: load app: %w", err)
		}
		family := newID()
		if tokens, err = s.issueTokens(ctx, t, p.User, app, session, family, nil); err != nil {
			return err
		}
		t.onCommit(func(ctx context.Context) {
			s.audit(ctx, meta, auditEntry{Actor: userActor(p.User.ID), Action: "session.reauthenticated", TargetType: "session",
				TargetID: session.ID.String(), Details: map[string]any{"method": in.Method}})
		})
		return nil
	})
	return tokens, err
}

// ListIdentities returns the caller's sign-in methods.
func (s *Service) ListIdentities(ctx context.Context, userID uuid.UUID) ([]dbgen.Identity, error) {
	ids, err := s.q.ListIdentitiesByUser(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("service: list identities: %w", err)
	}
	return ids, nil
}

// UnlinkIdentity removes one of the caller's sign-in methods (AUTH-8). The
// last one cannot be removed, or the account would be unreachable.
func (s *Service) UnlinkIdentity(ctx context.Context, meta RequestMeta, p *Principal, id uuid.UUID) error {
	if err := s.requireRecentAuth(p); err != nil {
		return err
	}
	return s.inTx(ctx, func(t *txScope) error {
		if _, err := t.q.GetUserForUpdate(ctx, dbgen.GetUserForUpdateParams{ID: p.User.ID, ProjectID: mustProject(ctx)}); err != nil {
			return fmt.Errorf("service: lock user: %w", err)
		}
		ids, err := t.q.ListIdentitiesByUser(ctx, p.User.ID)
		if err != nil {
			return fmt.Errorf("service: list identities: %w", err)
		}
		idx := slices.IndexFunc(ids, func(i dbgen.Identity) bool { return i.ID == id })
		if idx < 0 {
			return ErrNotFound
		}
		passkeys, err := t.q.CountPasskeys(ctx, p.User.ID)
		if err != nil {
			return fmt.Errorf("service: count passkeys: %w", err)
		}
		if len(ids) == 1 && passkeys == 0 {
			return newError(http.StatusConflict, "last_sign_in_method", "Add another way to sign in before removing this one.")
		}
		if _, err := t.q.DeleteIdentity(ctx, dbgen.DeleteIdentityParams{ID: id, UserID: p.User.ID}); err != nil {
			return fmt.Errorf("service: delete identity: %w", err)
		}
		if ids[idx].Provider == providerPassword {
			if err := t.q.DeletePasswordCredential(ctx, p.User.ID); err != nil {
				return fmt.Errorf("service: delete password: %w", err)
			}
		}
		t.onCommit(func(ctx context.Context) {
			s.audit(ctx, meta, auditEntry{Actor: userActor(p.User.ID), Action: "identity.unlinked", TargetType: "user",
				TargetID: p.User.ID.String(), Details: map[string]any{"provider": ids[idx].Provider}})
		})
		return nil
	})
}

func asError(err error, target **Error) bool {
	e, ok := err.(*Error) //nolint:errorlint // service errors are returned unwrapped
	*target = e
	return ok
}

// signInByEmailProof resolves the account for an address whose owner just
// proved they receive its mail (a magic link or an emailed code).
// knownUser is the account the proof was sent to, if one existed then. A new
// address becomes an account (after pre_sign_up); an account whose address
// was never verified loses its password, which nobody proved they own
// (account pre-hijacking).
func (s *Service) signInByEmailProof(ctx context.Context, t *txScope, meta RequestMeta, app dbgen.App, email string, knownUser *uuid.UUID, method string) (dbgen.User, error) {
	var user dbgen.User
	now := s.now()
	if knownUser == nil {
		// A new address. Someone may have registered it meanwhile; the
		// proof of ownership holds either way, so sign in to that account.
		existing, err := t.q.GetLiveUserByEmail(ctx, dbgen.GetLiveUserByEmailParams{Email: email, ProjectID: mustProject(ctx)})
		switch {
		case err == nil:
			knownUser = &existing.ID
		case !notFound(err):
			return dbgen.User{}, fmt.Errorf("service: look up user: %w", err)
		default:
			md, err := s.preSignUp(ctx, t, app, method, email, meta)
			if err != nil {
				return dbgen.User{}, err
			}
			user, err = s.createUser(ctx, t.q, dbgen.CreateUserParams{ProjectID: mustProject(ctx),
				ID: newID(), Email: email, EmailVerifiedAt: &now, Status: statusActive,
				PublicMetadata: md, PrivateMetadata: []byte("{}"), ServerMetadata: []byte("{}"), Now: now,
			})
			if err != nil {
				return dbgen.User{}, fmt.Errorf("service: create user: %w", err)
			}
			if _, err := t.q.CreateIdentity(ctx, dbgen.CreateIdentityParams{ProjectID: mustProject(ctx),
				ID: newID(), UserID: user.ID, Provider: providerEmail, ProviderSubject: user.ID.String(),
				ProviderEmail: &email, RawProfile: []byte("{}"), Now: now,
			}); err != nil {
				return dbgen.User{}, fmt.Errorf("service: create identity: %w", err)
			}
			t.emit(ctx, EventUserCreated, userPayload(user))
			t.onCommit(func(ctx context.Context) {
				s.audit(ctx, meta, auditEntry{Actor: userActor(user.ID), Action: "user.created", TargetType: "user",
					TargetID: user.ID.String(), Details: map[string]any{"method": method, "app_id": app.ID}})
			})
			return user, nil
		}
	}
	user, err := t.q.GetUserForUpdate(ctx, dbgen.GetUserForUpdateParams{ID: *knownUser, ProjectID: mustProject(ctx)})
	if err != nil || user.DeletedAt != nil || !sameEmail(email, user.Email) {
		return dbgen.User{}, ErrInvalidToken
	}
	switch user.Status {
	case statusDisabled, statusLocked:
		return dbgen.User{}, ErrAccountDisabled
	case statusUnverified:
		if err := t.q.DeletePasswordCredential(ctx, user.ID); err != nil {
			return dbgen.User{}, fmt.Errorf("service: remove unproven password: %w", err)
		}
		if err := t.q.DeleteIdentityByProvider(ctx, dbgen.DeleteIdentityByProviderParams{UserID: user.ID, Provider: providerPassword}); err != nil {
			return dbgen.User{}, fmt.Errorf("service: remove unproven password: %w", err)
		}
		if user, err = t.q.MarkUserEmailVerified(ctx, dbgen.MarkUserEmailVerifiedParams{ID: user.ID, Now: &now}); err != nil {
			return dbgen.User{}, fmt.Errorf("service: mark email verified: %w", err)
		}
	}
	return user, nil
}
