package service

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/og-auth/og-auth/server/internal/db/dbgen"
	ogmail "github.com/og-auth/og-auth/server/internal/mail"
	"github.com/og-auth/og-auth/server/internal/metrics"
	"github.com/og-auth/og-auth/server/internal/password"
	"github.com/og-auth/og-auth/server/internal/secrettoken"
)

// Verification token purposes and lifetimes.
const (
	purposeEmailVerify = "email_verify"
	purposeReset       = "reset"
	purposeEmailChange = "email_change"
	purposeMagicLink   = "magic_link"

	emailVerifyTTL = 24 * time.Hour
	resetTTL       = time.Hour
	magicLinkTTL   = 15 * time.Minute
)

const providerPassword = "password"

// SignUpInput is an email/password registration.
type SignUpInput struct {
	AppID       uuid.UUID
	Email       string
	Password    string
	DisplayName string
	Locale      string
}

// checkNewPassword applies the length policy and the breached-password
// check (SEC-2). If the breach service is unreachable the password is
// allowed: availability of sign-up must not hinge on a third party.
func (s *Service) checkNewPassword(ctx context.Context, field, pw string) *Error {
	if err := password.CheckPolicy(pw); err != nil {
		return validationError(FieldError{Field: field, Message: capitalise(err.Error()) + "."})
	}
	if minLen := s.settings(ctx).PasswordMinLength; utf8.RuneCountInString(pw) < minLen {
		return validationError(FieldError{Field: field, Message: fmt.Sprintf("Password must be at least %d characters.", minLen)})
	}
	breached, err := s.Breach.Breached(ctx, pw)
	if err != nil {
		s.Logger.WarnContext(ctx, "breached-password check unavailable; allowing password", slog.Any("err", err))
		return nil
	}
	if breached {
		return validationError(FieldError{Field: field, Message: capitalise(password.ErrBreached.Error()) + "."})
	}
	return nil
}

func capitalise(s string) string {
	if s == "" {
		return s
	}
	return string(s[0]-'a'+'A') + s[1:]
}

func (s *Service) storePassword(ctx context.Context, q *dbgen.Queries, userID uuid.UUID, hash string) error {
	params, _ := json.Marshal(s.Hasher.Params())
	if err := q.UpsertPasswordCredential(ctx, dbgen.UpsertPasswordCredentialParams{
		UserID: userID, Hash: hash, Algorithm: password.Algorithm, Params: params, Now: s.now(),
	}); err != nil {
		return fmt.Errorf("service: store password: %w", err)
	}
	return nil
}

// newVerificationToken invalidates outstanding tokens of the same purpose
// and stores a new one, returning the raw token for the email.
func (s *Service) newVerificationToken(ctx context.Context, q *dbgen.Queries, userID uuid.UUID, purpose, email string, ttl time.Duration) (string, error) {
	now := s.now()
	if err := q.ConsumeUserVerificationTokens(ctx, dbgen.ConsumeUserVerificationTokensParams{UserID: &userID, Purpose: purpose, Now: &now}); err != nil {
		return "", fmt.Errorf("service: invalidate old tokens: %w", err)
	}
	token, hash := secrettoken.NewOpaque()
	if err := q.CreateVerificationToken(ctx, dbgen.CreateVerificationTokenParams{ProjectID: mustProject(ctx),
		ID: newID(), UserID: &userID, Purpose: purpose, TokenHash: hash, Email: &email, ExpiresAt: now.Add(ttl), Now: now,
	}); err != nil {
		return "", fmt.Errorf("service: store verification token: %w", err)
	}
	return token, nil
}

func (s *Service) sendVerification(ctx context.Context, t *txScope, app dbgen.App, user dbgen.User) error {
	token, err := s.newVerificationToken(ctx, t.q, user.ID, purposeEmailVerify, user.Email, emailVerifyTTL)
	if err != nil {
		return err
	}
	data := actionLink(app, "verify_email", token)
	data.ExpiresIn = "24 hours"
	return s.Email.EnqueueEmail(ctx, t.tx, user.Email, ogmail.KindVerifyEmail, data)
}

// SignUp registers an account (AUTH-1). For a well-formed request the
// outcome is the same whether or not the address is already registered:
// nil, and an email to the address (SEC-5).
func (s *Service) SignUp(ctx context.Context, meta RequestMeta, in SignUpInput) error {
	if err := s.allowIP(ctx, "signup", meta, 10); err != nil {
		return err
	}
	email, ok := normalizeEmail(in.Email)
	if !ok {
		return validationError(FieldError{Field: "email", Message: "Enter a valid email address."})
	}
	if len(in.DisplayName) > 200 || len(in.Locale) > 35 {
		return validationError(FieldError{Field: "display_name", Message: "That value is too long."})
	}
	ctx, app, err := s.enterApp(ctx, in.AppID)
	if err != nil {
		return err
	}
	if verr := s.checkNewPassword(ctx, "password", in.Password); verr != nil {
		return verr
	}
	if err := s.refuseIfSSOEnforced(ctx, meta, app.ProjectID, email); err != nil {
		return err
	}
	// Always hash, so timing does not reveal an existing account.
	hash, err := s.Hasher.Hash(ctx, in.Password)
	if err != nil {
		return err
	}
	// EVT-5. Asked for every well-formed sign-up, existing address or not,
	// so a refusal reveals nothing about which addresses have accounts.
	publicMetadata, err := s.preSignUp(ctx, nil, app, "password", email, meta)
	if err != nil {
		return err
	}

	err = s.inTx(ctx, func(t *txScope) error {
		existing, err := t.q.GetLiveUserByEmail(ctx, dbgen.GetLiveUserByEmailParams{Email: email, ProjectID: mustProject(ctx)})
		switch {
		case err == nil && existing.Status == "unverified":
			// Nobody has proven they own this address yet. Replace the
			// password with this caller's, so whoever registered first
			// cannot keep a working password on an account the real owner
			// later verifies ("pre-hijacking").
			if err := s.storePassword(ctx, t.q, existing.ID, hash); err != nil {
				return err
			}
			return s.sendVerification(ctx, t, app, existing)
		case err == nil:
			t.onCommit(func(ctx context.Context) {
				s.audit(ctx, meta, auditEntry{Actor: anonymous, Action: "user.signup", TargetType: "user",
					TargetID: existing.ID.String(), Result: resultDenied, Details: map[string]any{"reason": "already_registered"}})
			})
			return s.Email.EnqueueEmail(ctx, t.tx, existing.Email, ogmail.KindAccountExists, ogmail.Data{AppName: app.Name})
		case !notFound(err):
			return fmt.Errorf("service: look up user: %w", err)
		}

		user, err := s.createUser(ctx, t.q, dbgen.CreateUserParams{ProjectID: mustProject(ctx),
			ID: newID(), Email: email, Status: "unverified",
			DisplayName: strPtr(in.DisplayName), Locale: strPtr(in.Locale),
			PublicMetadata: publicMetadata, PrivateMetadata: []byte("{}"), ServerMetadata: []byte("{}"), Now: s.now(),
		})
		if err != nil {
			return fmt.Errorf("service: create user: %w", err)
		}
		if _, err := t.q.CreateIdentity(ctx, dbgen.CreateIdentityParams{ProjectID: mustProject(ctx),
			ID: newID(), UserID: user.ID, Provider: providerPassword, ProviderSubject: user.ID.String(),
			ProviderEmail: &email, RawProfile: []byte("{}"), Now: s.now(),
		}); err != nil {
			return fmt.Errorf("service: create identity: %w", err)
		}
		if err := s.storePassword(ctx, t.q, user.ID, hash); err != nil {
			return err
		}
		t.emit(ctx, EventUserCreated, userPayload(user))
		t.onCommit(func(ctx context.Context) {
			s.audit(ctx, meta, auditEntry{Actor: userActor(user.ID), Action: "user.created", TargetType: "user",
				TargetID: user.ID.String(), Details: map[string]any{"method": "password", "app_id": app.ID}})
		})
		return s.sendVerification(ctx, t, app, user)
	})
	if isUniqueViolation(err) {
		return nil // lost a race with an identical sign-up; same outcome
	}
	return err
}

// ResendVerification sends a fresh verification email if the address
// belongs to an unverified account. It always returns nil for a
// well-formed request.
func (s *Service) ResendVerification(ctx context.Context, meta RequestMeta, appID uuid.UUID, rawEmail string) error {
	if err := s.allowIP(ctx, "resend", meta, 10); err != nil {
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
	if err := s.allow(ctx, "resend:acct", acctKey(ctx, email), 3, 10*time.Minute); err != nil {
		return nil //nolint:nilerr // do not reveal per-address throttling
	}
	s.background(ctx, "resend verification", func(ctx context.Context) error {
		return s.inTx(ctx, func(t *txScope) error {
			user, err := t.q.GetLiveUserByEmail(ctx, dbgen.GetLiveUserByEmailParams{Email: email, ProjectID: mustProject(ctx)})
			if notFound(err) || (err == nil && user.Status != "unverified") {
				return nil
			} else if err != nil {
				return err
			}
			return s.sendVerification(ctx, t, app, user)
		})
	})
	return nil
}

// consumeToken loads a verification token by its raw value, checks it is
// usable for one of purposes, and marks it used.
func (s *Service) consumeToken(ctx context.Context, q *dbgen.Queries, raw string, purposes ...string) (dbgen.VerificationToken, error) {
	if raw == "" || len(raw) > 512 {
		return dbgen.VerificationToken{}, ErrInvalidToken
	}
	vt, err := q.GetVerificationTokenForUpdate(ctx, secrettoken.Hash(raw))
	if notFound(err) {
		return dbgen.VerificationToken{}, ErrInvalidToken
	} else if err != nil {
		return dbgen.VerificationToken{}, fmt.Errorf("service: load verification token: %w", err)
	}
	now := s.now()
	okPurpose := false
	for _, p := range purposes {
		okPurpose = okPurpose || vt.Purpose == p
	}
	if !okPurpose || vt.ConsumedAt != nil || !now.Before(vt.ExpiresAt) || (vt.UserID == nil && vt.Purpose != purposeMagicLink) {
		return dbgen.VerificationToken{}, ErrInvalidToken
	}
	if err := q.ConsumeVerificationToken(ctx, dbgen.ConsumeVerificationTokenParams{ID: vt.ID, Now: &now}); err != nil {
		return dbgen.VerificationToken{}, fmt.Errorf("service: consume verification token: %w", err)
	}
	return vt, nil
}

// VerifyEmail consumes an email-verification or email-change token (AUTH-2).
func (s *Service) VerifyEmail(ctx context.Context, meta RequestMeta, raw string) error {
	if err := s.allowIP(ctx, "verify", meta, 30); err != nil {
		return err
	}
	return s.inTx(ctx, func(t *txScope) error {
		vt, err := s.consumeToken(ctx, t.q, raw, purposeEmailVerify, purposeEmailChange)
		if err != nil {
			return err
		}
		ctx := t.enter(ctx, vt.ProjectID)
		user, err := t.q.GetUserForUpdate(ctx, dbgen.GetUserForUpdateParams{ID: *vt.UserID, ProjectID: mustProject(ctx)})
		if err != nil || user.DeletedAt != nil || vt.Email == nil {
			return ErrInvalidToken
		}
		now := s.now()

		if vt.Purpose == purposeEmailVerify {
			// The token only vouches for the address it was sent to.
			if !sameEmail(*vt.Email, user.Email) {
				return ErrInvalidToken
			}
			if _, err := t.q.MarkUserEmailVerified(ctx, dbgen.MarkUserEmailVerifiedParams{ID: user.ID, Now: &now}); err != nil {
				return fmt.Errorf("service: mark email verified: %w", err)
			}
			if verified, err := t.q.GetUser(ctx, dbgen.GetUserParams{ID: user.ID, ProjectID: mustProject(ctx)}); err == nil {
				t.emit(ctx, EventUserUpdated, userPayload(verified))
			}
			t.onCommit(func(ctx context.Context) {
				s.audit(ctx, meta, auditEntry{Actor: userActor(user.ID), Action: "user.email_verified", TargetType: "user", TargetID: user.ID.String()})
			})
			return nil
		}

		// Email change: the new address may have been taken in the meantime.
		if _, err := t.q.UpdateUser(ctx, dbgen.UpdateUserParams{ProjectID: mustProject(ctx),
			ID: user.ID, Now: now, SetEmail: true, Email: *vt.Email, SetEmailVerifiedAt: true, EmailVerifiedAt: &now, Status: user.Status,
		}); isUniqueViolation(err) {
			return ErrInvalidToken
		} else if err != nil {
			return fmt.Errorf("service: change email: %w", err)
		}
		if changed, err := t.q.GetUser(ctx, dbgen.GetUserParams{ID: user.ID, ProjectID: mustProject(ctx)}); err == nil {
			t.emit(ctx, EventUserUpdated, userPayload(changed))
		}
		t.onCommit(func(ctx context.Context) {
			s.audit(ctx, meta, auditEntry{Actor: userActor(user.ID), Action: "user.email_changed", TargetType: "user", TargetID: user.ID.String()})
		})
		// REV-3: an email change ends every session.
		return s.revokeUserSessionsTx(ctx, t, meta, user.ID, nil, ReasonPolicy, userActor(user.ID))
	})
}

func sameEmail(a, b string) bool { return equalFold(a, b) }

func equalFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		ca, cb := a[i], b[i]
		if 'A' <= ca && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if 'A' <= cb && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

// ForgotPassword emails a reset link if the address has an account. It
// always returns nil for a well-formed request, and does the account lookup
// after responding so timing reveals nothing (SEC-5).
func (s *Service) ForgotPassword(ctx context.Context, meta RequestMeta, appID uuid.UUID, rawEmail string) error {
	if err := s.allowIP(ctx, "forgot", meta, 10); err != nil {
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
	if err := s.allow(ctx, "forgot:acct", acctKey(ctx, email), 3, 10*time.Minute); err != nil {
		return nil //nolint:nilerr // do not reveal per-address throttling
	}
	s.background(ctx, "password reset email", func(ctx context.Context) error {
		return s.inTx(ctx, func(t *txScope) error {
			user, err := t.q.GetLiveUserByEmail(ctx, dbgen.GetLiveUserByEmailParams{Email: email, ProjectID: mustProject(ctx)})
			if notFound(err) || (err == nil && user.Status == "disabled") {
				return nil
			} else if err != nil {
				return err
			}
			token, err := s.newVerificationToken(ctx, t.q, user.ID, purposeReset, user.Email, resetTTL)
			if err != nil {
				return err
			}
			data := actionLink(app, "reset_password", token)
			data.ExpiresIn = "1 hour"
			t.onCommit(func(ctx context.Context) {
				s.audit(ctx, meta, auditEntry{Actor: anonymous, Action: "password.reset_requested", TargetType: "user", TargetID: user.ID.String()})
			})
			return s.Email.EnqueueEmail(ctx, t.tx, user.Email, ogmail.KindResetPassword, data)
		})
	})
	return nil
}

// ResetPassword sets a new password with a reset token and revokes every
// session (AUTH-3).
func (s *Service) ResetPassword(ctx context.Context, meta RequestMeta, raw, newPassword string) error {
	if err := s.allowIP(ctx, "reset", meta, 10); err != nil {
		return err
	}
	if verr := s.checkNewPassword(ctx, "new_password", newPassword); verr != nil {
		return verr
	}
	hash, err := s.Hasher.Hash(ctx, newPassword)
	if err != nil {
		return err
	}
	return s.inTx(ctx, func(t *txScope) error {
		vt, err := s.consumeToken(ctx, t.q, raw, purposeReset)
		if err != nil {
			return err
		}
		ctx := t.enter(ctx, vt.ProjectID)
		user, err := t.q.GetUserForUpdate(ctx, dbgen.GetUserForUpdateParams{ID: *vt.UserID, ProjectID: mustProject(ctx)})
		if err != nil || user.DeletedAt != nil || user.Status == "disabled" {
			return ErrInvalidToken
		}
		if err := s.storePassword(ctx, t.q, user.ID, hash); err != nil {
			return err
		}
		if _, err := t.q.GetIdentityByProviderSubject(ctx, dbgen.GetIdentityByProviderSubjectParams{ProjectID: mustProject(ctx),
			Provider: providerPassword, ProviderSubject: user.ID.String(),
		}); notFound(err) {
			// A social-only account gaining a password.
			if _, err := t.q.CreateIdentity(ctx, dbgen.CreateIdentityParams{ProjectID: mustProject(ctx),
				ID: newID(), UserID: user.ID, Provider: providerPassword, ProviderSubject: user.ID.String(),
				ProviderEmail: &user.Email, RawProfile: []byte("{}"), Now: s.now(),
			}); err != nil {
				return fmt.Errorf("service: create identity: %w", err)
			}
		} else if err != nil {
			return fmt.Errorf("service: load identity: %w", err)
		}
		// Receiving the reset email proves ownership of the address.
		if user.Status == "unverified" && vt.Email != nil && sameEmail(*vt.Email, user.Email) {
			now := s.now()
			if _, err := t.q.MarkUserEmailVerified(ctx, dbgen.MarkUserEmailVerifiedParams{ID: user.ID, Now: &now}); err != nil {
				return fmt.Errorf("service: mark email verified: %w", err)
			}
		}
		t.emit(ctx, EventPasswordChanged, map[string]any{"user_id": user.ID, "via": "reset"})
		t.onCommit(func(ctx context.Context) {
			s.Limiter.Reset(ctx, user.ID.String())
			s.audit(ctx, meta, auditEntry{Actor: userActor(user.ID), Action: "password.changed", TargetType: "user",
				TargetID: user.ID.String(), Details: map[string]any{"via": "reset"}})
		})
		if err := s.Email.EnqueueEmail(ctx, t.tx, user.Email, ogmail.KindPasswordChanged, ogmail.Data{AppName: s.appNameFor(ctx, t.q, user.ID)}); err != nil {
			return err
		}
		return s.revokeUserSessionsTx(ctx, t, meta, user.ID, nil, ReasonPasswordChange, userActor(user.ID))
	})
}

// appNameFor picks a name for notification emails that are not tied to a
// request's app: the app of the user's most recent session, else the product.
func (s *Service) appNameFor(ctx context.Context, q *dbgen.Queries, userID uuid.UUID) string {
	if sessions, err := q.ListSessionsByUser(ctx, userID); err == nil && len(sessions) > 0 {
		if app, err := q.GetApp(ctx, sessions[0].AppID); err == nil {
			return app.Name
		}
	}
	return "Og-Auth"
}

// SignInResult is either tokens or a pending MFA challenge.
type SignInResult struct {
	Tokens *Tokens
	MFA    *MFAChallenge
	// MFAEnrollment means a policy requires a second factor the user has
	// not set up yet (AUTH-11).
	MFAEnrollment *MFAEnrollmentChallenge
}

// SignInPassword authenticates with email and password (AUTH-1).
//
// Unknown address, wrong password and locked-out account all produce the
// same error after the same amount of work.
func (s *Service) SignInPassword(ctx context.Context, meta RequestMeta, appID uuid.UUID, rawEmail, pw string) (*SignInResult, error) {
	if err := s.allowIP(ctx, "signin", meta, 20); err != nil {
		return nil, err
	}
	if len(pw) > 4*password.MaxLength {
		return nil, ErrInvalidCredentials
	}
	email, ok := normalizeEmail(rawEmail)
	if !ok {
		s.Hasher.VerifyDummy(ctx, pw)
		return nil, ErrInvalidCredentials
	}
	ctx, app, err := s.enterApp(ctx, appID)
	if err != nil {
		return nil, err
	}
	if err := s.allow(ctx, "signin:acct", acctKey(ctx, email), 5, time.Minute); err != nil {
		return nil, err
	}

	user, err := s.q.GetLiveUserByEmail(ctx, dbgen.GetLiveUserByEmailParams{Email: email, ProjectID: mustProject(ctx)})
	if notFound(err) {
		s.Hasher.VerifyDummy(ctx, pw)
		s.audit(ctx, meta, auditEntry{Actor: anonymous, Action: "signin.password", Result: resultFailure, Details: map[string]any{"reason": "unknown_account"}})
		return nil, ErrInvalidCredentials
	} else if err != nil {
		return nil, fmt.Errorf("service: look up user: %w", err)
	}
	fail := func(reason string) (*SignInResult, error) {
		metrics.SignIns.WithLabelValues("password", "failure").Inc()
		s.audit(ctx, meta, auditEntry{Actor: userActor(user.ID), Action: "signin.password", TargetType: "user",
			TargetID: user.ID.String(), Result: resultFailure, Details: map[string]any{"reason": reason}})
		return nil, ErrInvalidCredentials
	}

	cred, err := s.q.GetPasswordCredential(ctx, user.ID)
	if notFound(err) {
		s.Hasher.VerifyDummy(ctx, pw) // social-only account
		return fail("no_password")
	} else if err != nil {
		return nil, fmt.Errorf("service: load password: %w", err)
	}
	// SEC-4: a locked-out account behaves exactly like a wrong password, and
	// the guess is not evaluated, so the lock cannot be used as an oracle.
	if locked, _ := s.Limiter.Locked(ctx, user.ID.String()); locked {
		s.Hasher.VerifyDummy(ctx, pw)
		return fail("locked_out")
	}
	match, rehash, err := s.Hasher.VerifyAny(ctx, cred.Algorithm, pw, cred.Hash)
	if err != nil {
		return nil, fmt.Errorf("service: verify password: %w", err)
	}
	if !match {
		if lock := s.Limiter.RecordFailure(ctx, user.ID.String()); lock > 0 {
			if err := s.emitNow(ctx, EventUserLocked, map[string]any{"user_id": user.ID, "status": "locked_out", "seconds": int(lock.Seconds())}); err != nil {
				s.Logger.WarnContext(ctx, "lockout event not recorded", "err", err)
			}
			s.audit(ctx, meta, auditEntry{Actor: systemActor, Action: "user.locked_out", TargetType: "user",
				TargetID: user.ID.String(), Details: map[string]any{"seconds": int(lock.Seconds())}})
		}
		return fail("wrong_password")
	}
	s.Limiter.Reset(ctx, user.ID.String())

	// The password is proven; from here it is safe to be specific.
	switch user.Status {
	case "unverified":
		return nil, ErrEmailNotVerified
	case "disabled", "locked":
		s.audit(ctx, meta, auditEntry{Actor: userActor(user.ID), Action: "signin.password", TargetType: "user",
			TargetID: user.ID.String(), Result: resultDenied, Details: map[string]any{"reason": user.Status}})
		return nil, ErrAccountDisabled
	}

	if rehash {
		// SEC-1: transparently upgrade hashes made with older parameters.
		if fresh, err := s.Hasher.Hash(ctx, pw); err == nil {
			if err := s.storePassword(ctx, s.q, user.ID, fresh); err != nil {
				s.Logger.WarnContext(ctx, "password rehash failed", slog.Any("err", err))
			}
		}
	}
	return s.completeFirstFactor(ctx, meta, user, app, []string{amrPassword})
}

// completeFirstFactor either starts a session or, if the user has a second
// factor, issues an MFA challenge. A user whom a policy requires to use
// two-step verification, and who has no second factor, must enroll one
// first (AUTH-11).
func (s *Service) completeFirstFactor(ctx context.Context, meta RequestMeta, user dbgen.User, app dbgen.App, amr []string) (*SignInResult, error) {
	if err := s.refuseIfSSOEnforced(ctx, meta, user.ProjectID, user.Email); err != nil {
		return nil, err
	}
	return s.completeSSOFirstFactor(ctx, meta, user, app, amr)
}

// completeSSOFirstFactor is completeFirstFactor for SAML sign-in, which
// SSO enforcement allows.
func (s *Service) completeSSOFirstFactor(ctx context.Context, meta RequestMeta, user dbgen.User, app dbgen.App, amr []string) (*SignInResult, error) {
	counts, err := s.q.CountSecondFactors(ctx, user.ID)
	if err != nil {
		return nil, fmt.Errorf("service: count factors: %w", err)
	}
	if counts.Totp+counts.Webauthn > 0 {
		challenge, err := s.newMFAChallenge(ctx, user.ID, app.ID, amr, counts.Totp > 0, counts.Webauthn > 0)
		if err != nil {
			return nil, err
		}
		return &SignInResult{MFA: challenge}, nil
	}
	if !slices.Contains(amr, amrMFA) {
		required, err := s.mfaRequired(ctx, s.q, user, app)
		if err != nil {
			return nil, err
		}
		if required {
			enrollment, err := s.newMFAEnrollment(ctx, user, app, amr)
			if err != nil {
				return nil, err
			}
			s.audit(ctx, meta, auditEntry{Actor: userActor(user.ID), Action: "signin.mfa_enrollment_required", TargetType: "user",
				TargetID: user.ID.String(), Details: map[string]any{"app_id": app.ID}})
			return &SignInResult{MFAEnrollment: enrollment}, nil
		}
	}
	var tokens *Tokens
	err = s.inTx(ctx, func(t *txScope) error {
		tokens, err = s.startSession(ctx, t, user, app, amr, meta)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &SignInResult{Tokens: tokens}, nil
}

// ProfileUpdate changes self-service profile fields. A nil outer pointer
// leaves the field alone; a non-nil pointer to nil clears it.
type ProfileUpdate struct {
	Phone, DisplayName, AvatarURL, Locale **string
}

// UpdateProfile changes the caller's own profile (USR-6).
func (s *Service) UpdateProfile(ctx context.Context, meta RequestMeta, p *Principal, in ProfileUpdate) (dbgen.User, error) {
	params := dbgen.UpdateUserParams{ProjectID: mustProject(ctx), ID: p.User.ID, Now: s.now(), Email: p.User.Email, Status: p.User.Status}
	set := func(src **string, flag *bool, dst **string) {
		if src != nil {
			*flag, *dst = true, *src
		}
	}
	set(in.Phone, &params.SetPhone, &params.Phone)
	set(in.DisplayName, &params.SetDisplayName, &params.DisplayName)
	set(in.AvatarURL, &params.SetAvatarUrl, &params.AvatarUrl)
	set(in.Locale, &params.SetLocale, &params.Locale)
	var user dbgen.User
	err := s.inTx(ctx, func(t *txScope) (err error) {
		if user, err = t.q.UpdateUser(ctx, params); err != nil {
			return fmt.Errorf("service: update profile: %w", err)
		}
		t.emit(ctx, EventUserUpdated, userPayload(user))
		return nil
	})
	if err != nil {
		return dbgen.User{}, err
	}
	s.audit(ctx, meta, auditEntry{Actor: userActor(user.ID), Action: "user.updated", TargetType: "user", TargetID: user.ID.String()})
	return user, nil
}

// verifyCurrentPassword re-checks the caller's password for a sensitive
// change, with the same throttling as sign-in.
// q is the caller's: its transaction's when it has one.
func (s *Service) verifyCurrentPassword(ctx context.Context, q *dbgen.Queries, p *Principal, pw string) error {
	if err := forbidImpersonation(p); err != nil {
		return err
	}
	if err := s.allow(ctx, "reauth", p.User.ID.String(), 5, time.Minute); err != nil {
		return err
	}
	wrong := validationError(FieldError{Field: "current_password", Message: "That password is incorrect."})
	cred, err := q.GetPasswordCredential(ctx, p.User.ID)
	if notFound(err) {
		s.Hasher.VerifyDummy(ctx, pw)
		return wrong
	} else if err != nil {
		return fmt.Errorf("service: load password: %w", err)
	}
	match, _, err := s.Hasher.VerifyAny(ctx, cred.Algorithm, pw, cred.Hash)
	if err != nil {
		return fmt.Errorf("service: verify password: %w", err)
	}
	if !match {
		return wrong
	}
	return nil
}

// ChangePassword changes the caller's password and signs out their other
// devices (USR-6, REV-3).
func (s *Service) ChangePassword(ctx context.Context, meta RequestMeta, p *Principal, current, next string) error {
	if err := s.verifyCurrentPassword(ctx, s.q, p, current); err != nil {
		return err
	}
	if verr := s.checkNewPassword(ctx, "new_password", next); verr != nil {
		return verr
	}
	hash, err := s.Hasher.Hash(ctx, next)
	if err != nil {
		return err
	}
	return s.inTx(ctx, func(t *txScope) error {
		if err := s.storePassword(ctx, t.q, p.User.ID, hash); err != nil {
			return err
		}
		t.emit(ctx, EventPasswordChanged, map[string]any{"user_id": p.User.ID, "via": "change"})
		t.onCommit(func(ctx context.Context) {
			s.audit(ctx, meta, auditEntry{Actor: userActor(p.User.ID), Action: "password.changed", TargetType: "user",
				TargetID: p.User.ID.String(), Details: map[string]any{"via": "change"}})
		})
		if err := s.Email.EnqueueEmail(ctx, t.tx, p.User.Email, ogmail.KindPasswordChanged, ogmail.Data{AppName: s.appNameFor(ctx, t.q, p.User.ID)}); err != nil {
			return err
		}
		return s.revokeUserSessionsTx(ctx, t, meta, p.User.ID, &p.Session.ID, ReasonPasswordChange, userActor(p.User.ID))
	})
}

// ChangeEmail starts an email change by sending a confirmation link to the
// new address (USR-6). Nothing changes until the link is used. If the
// address is already taken the call still succeeds, without sending.
func (s *Service) ChangeEmail(ctx context.Context, meta RequestMeta, p *Principal, rawEmail, currentPassword string) error {
	email, ok := normalizeEmail(rawEmail)
	if !ok {
		return validationError(FieldError{Field: "new_email", Message: "Enter a valid email address."})
	}
	if err := s.verifyCurrentPassword(ctx, s.q, p, currentPassword); err != nil {
		return err
	}
	if sameEmail(email, p.User.Email) {
		return validationError(FieldError{Field: "new_email", Message: "That is already your email address."})
	}
	app, err := s.q.GetApp(ctx, p.Session.AppID)
	if err != nil {
		return fmt.Errorf("service: load app: %w", err)
	}
	return s.inTx(ctx, func(t *txScope) error {
		if _, err := t.q.GetLiveUserByEmail(ctx, dbgen.GetLiveUserByEmailParams{Email: email, ProjectID: mustProject(ctx)}); err == nil {
			return nil // taken: stay silent (SEC-5)
		} else if !notFound(err) {
			return fmt.Errorf("service: look up user: %w", err)
		}
		token, err := s.newVerificationToken(ctx, t.q, p.User.ID, purposeEmailChange, email, emailVerifyTTL)
		if err != nil {
			return err
		}
		data := actionLink(app, "verify_email", token)
		data.ExpiresIn = "24 hours"
		t.onCommit(func(ctx context.Context) {
			s.audit(ctx, meta, auditEntry{Actor: userActor(p.User.ID), Action: "user.email_change_requested", TargetType: "user", TargetID: p.User.ID.String()})
		})
		return s.Email.EnqueueEmail(ctx, t.tx, email, ogmail.KindEmailChange, data)
	})
}

// requireRecentAuth guards sensitive self-service actions.
func (s *Service) requireRecentAuth(p *Principal) error {
	if err := forbidImpersonation(p); err != nil {
		return err
	}
	if s.now().Sub(p.Session.AuthTime) > recentAuthWindow {
		return ErrReauthRequired
	}
	return nil
}

// DeleteAccount soft-deletes the caller's account and ends every session
// (USR-6). It requires a recent sign-in.
func (s *Service) DeleteAccount(ctx context.Context, meta RequestMeta, p *Principal) error {
	if err := s.requireRecentAuth(p); err != nil {
		return err
	}
	return s.inTx(ctx, func(t *txScope) error {
		return s.deleteUserTx(ctx, t, meta, p.User.ID, false, userActor(p.User.ID))
	})
}

// deleteUserTx soft- or hard-deletes a user after revoking their sessions.
func (s *Service) deleteUserTx(ctx context.Context, t *txScope, meta RequestMeta, userID uuid.UUID, hard bool, actor Actor) error {
	if err := s.revokeUserSessionsTx(ctx, t, meta, userID, nil, ReasonPolicy, actor); err != nil {
		return err
	}
	now := s.now()
	var n int64
	var err error
	if hard {
		// Erase personal data now; the emptied row is removed by the
		// maintenance job once its access tokens can no longer be live.
		if err := t.q.DeleteUserCredentials(ctx, &userID); err != nil {
			return fmt.Errorf("service: delete user credentials: %w", err)
		}
		n, err = t.q.EraseUser(ctx, dbgen.EraseUserParams{ID: userID, Now: now})
	} else {
		n, err = t.q.SoftDeleteUser(ctx, dbgen.SoftDeleteUserParams{ProjectID: mustProject(ctx), ID: userID, Now: &now})
	}
	if err != nil {
		return fmt.Errorf("service: delete user: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	t.emit(ctx, EventUserDeleted, map[string]any{"user_id": userID, "hard": hard})
	t.onCommit(func(ctx context.Context) {
		s.audit(ctx, meta, auditEntry{Actor: actor, Action: "user.deleted", TargetType: "user", TargetID: userID.String(),
			Details: map[string]any{"hard": hard}})
	})
	return nil
}
