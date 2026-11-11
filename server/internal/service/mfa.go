package service

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"github.com/og-auth/og-auth/server/internal/db/dbgen"
	ogmail "github.com/og-auth/og-auth/server/internal/mail"
	"github.com/og-auth/og-auth/server/internal/secrettoken"
)

// MFA factor types and verification methods.
const (
	FactorTOTP          = "totp"
	FactorRecoveryCodes = "recovery_codes"

	MethodTOTP         = "totp"
	MethodRecoveryCode = "recovery_code"
)

const (
	totpPeriod         = 30
	totpSecretBytes    = 20
	recoveryCodeCount  = 10
	maxTOTPFactors     = 5
	mfaChallengeTTL    = 5 * time.Minute
	mfaChallengeTries  = 5
	recoveryCodeGroups = 4
)

var totpOpts = totp.ValidateOpts{Period: totpPeriod, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1}

// MFAChallenge is returned by sign-in when a second factor is required.
type MFAChallenge struct {
	Token   string
	Factors []string
}

type mfaChallengeState struct {
	UserID uuid.UUID `json:"u"`
	AppID  uuid.UUID `json:"a"`
	AMR    []string  `json:"amr"`
	Tries  int       `json:"t"`
}

func mfaKey(token string) string { return "mfa:" + hex.EncodeToString(secrettoken.Hash(token)) }

var errMFAUnavailable = newError(http.StatusServiceUnavailable, "mfa_unavailable", "Two-step verification is temporarily unavailable. Try again shortly.")

// newMFAChallenge stores a pending second-factor step in Redis (§6.6). The
// token is high-entropy and stored hashed, so reading Redis does not let
// anyone complete someone else's sign-in.
func (s *Service) newMFAChallenge(ctx context.Context, userID, appID uuid.UUID, amr []string, hasTOTP, hasPasskey bool) (*MFAChallenge, error) {
	if s.Redis == nil {
		return nil, errMFAUnavailable
	}
	token, _ := secrettoken.NewOpaque()
	raw, _ := json.Marshal(mfaChallengeState{UserID: userID, AppID: appID, AMR: amr})
	if err := s.Redis.Set(ctx, mfaKey(token), raw, mfaChallengeTTL).Err(); err != nil {
		s.Logger.ErrorContext(ctx, "mfa challenge could not be stored", "err", err)
		return nil, errMFAUnavailable // fail closed: never skip the second factor
	}
	factors := []string{}
	if hasTOTP {
		factors = append(factors, FactorTOTP)
	}
	if hasPasskey {
		factors = append(factors, FactorWebAuthn)
	}
	return &MFAChallenge{Token: token, Factors: append(factors, FactorRecoveryCodes)}, nil
}

// VerifyMFA completes sign-in with a TOTP or recovery code (AUTH-10).
func (s *Service) VerifyMFA(ctx context.Context, meta RequestMeta, token, method, code string) (*Tokens, error) {
	if err := s.allowIP(ctx, "mfa", meta, 20); err != nil {
		return nil, err
	}
	if s.Redis == nil {
		return nil, errMFAUnavailable
	}
	if token == "" || len(token) > 512 || (method != MethodTOTP && method != MethodRecoveryCode && method != MethodWebAuthn) {
		return nil, ErrInvalidMFA
	}
	// Take the challenge out while it is being checked, so parallel guesses
	// cannot share one attempt budget.
	key := mfaKey(token)
	ttl, _ := s.Redis.PTTL(ctx, key).Result()
	raw, err := s.Redis.GetDel(ctx, key).Bytes()
	if err != nil {
		return nil, ErrInvalidMFA
	}
	var state mfaChallengeState
	if json.Unmarshal(raw, &state) != nil {
		return nil, ErrInvalidMFA
	}

	var tokens *Tokens
	err = s.inTx(ctx, func(t *txScope) error {
		app, err := t.q.GetApp(ctx, state.AppID)
		if err != nil {
			return ErrInvalidMFA
		}
		ctx := t.enter(ctx, app.ProjectID)
		user, err := t.q.GetUser(ctx, dbgen.GetUserParams{ID: state.UserID, ProjectID: app.ProjectID})
		if err != nil || user.Status != "active" {
			return ErrInvalidMFA
		}
		ok, err := s.checkSecondFactor(ctx, t, user.ID, method, code)
		if err != nil {
			return err
		}
		if !ok {
			return ErrInvalidMFA
		}
		amr := append(slices.Clone(state.AMR), amrMFA)
		switch method {
		case MethodTOTP:
			amr = append(amr, amrOTP)
		case MethodWebAuthn:
			amr = append(amr, amrHardwareKey)
		}
		tokens, err = s.startSession(ctx, t, user, app, amr, meta)
		return err
	})
	if err == nil {
		return tokens, nil
	}
	if err == ErrInvalidMFA { //nolint:errorlint // sentinel returned unwrapped above
		s.audit(ctx, meta, auditEntry{Actor: userActor(state.UserID), Action: "signin.mfa", TargetType: "user",
			TargetID: state.UserID.String(), Result: resultFailure, Details: map[string]any{"method": method}})
		// Put the challenge back for another try, until the budget runs out.
		if state.Tries++; state.Tries < mfaChallengeTries && ttl > time.Second {
			if again, mErr := json.Marshal(state); mErr == nil {
				s.Redis.Set(context.WithoutCancel(ctx), key, again, ttl)
			}
		}
	}
	return nil, err
}

// checkSecondFactor validates a code against the user's factors and records
// its use so it cannot be replayed.
func (s *Service) checkSecondFactor(ctx context.Context, t *txScope, userID uuid.UUID, method, code string) (bool, error) {
	// Independent of the challenge budget: bounds guessing across challenges.
	if err := s.allow(ctx, "mfa:user", userID.String(), 10, 5*time.Minute); err != nil {
		return false, err
	}
	if method == MethodRecoveryCode {
		return s.useRecoveryCode(ctx, t, userID, code)
	}
	if method == MethodWebAuthn {
		// code is "<challenge id>\n<credential JSON>".
		challengeID, credential, ok := strings.Cut(code, "\n")
		if !ok {
			return false, nil
		}
		return s.checkPasskeyFactor(ctx, t, userID, challengeID, json.RawMessage(credential))
	}
	factors, err := t.q.ListVerifiedMfaFactorsForUpdate(ctx, dbgen.ListVerifiedMfaFactorsForUpdateParams{UserID: userID, Type: FactorTOTP})
	if err != nil {
		return false, fmt.Errorf("service: load factors: %w", err)
	}
	for _, f := range factors {
		ok, err := s.checkTOTP(ctx, t.q, f, code)
		if err != nil || ok {
			return ok, err
		}
	}
	return false, nil
}

func totpAAD(factorID uuid.UUID) []byte { return []byte("mfa_factors:" + factorID.String()) }

// checkTOTP validates code for factor f, allowing one period of clock skew
// either way, and rejects any code at or before the last accepted period so
// an observed code cannot be replayed (RFC 6238 §5.2).
func (s *Service) checkTOTP(ctx context.Context, q *dbgen.Queries, f dbgen.MfaFactor, code string) (bool, error) {
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(code) != 6 {
		return false, nil
	}
	secret, err := s.Sealer.Open(ctx, f.SecretEncrypted, totpAAD(f.ID))
	if err != nil {
		return false, fmt.Errorf("service: decrypt TOTP secret: %w", err)
	}
	encoded := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret)
	clear(secret)

	now := s.Now()
	lastStep := int64(-1)
	if f.LastUsedAt != nil {
		lastStep = f.LastUsedAt.Unix() / totpPeriod
	}
	for _, skew := range []int64{0, -1, 1} {
		step := now.Unix()/totpPeriod + skew
		stepTime := time.Unix(step*totpPeriod, 0)
		ok, err := totp.ValidateCustom(code, encoded, stepTime, totp.ValidateOpts{
			Period: totpOpts.Period, Skew: 0, Digits: totpOpts.Digits, Algorithm: totpOpts.Algorithm,
		})
		if err != nil || !ok {
			continue
		}
		if step <= lastStep {
			return false, nil // replay
		}
		// Record the period the code belongs to, not the wall clock.
		if err := q.MarkMfaFactorUsed(ctx, dbgen.MarkMfaFactorUsedParams{ID: f.ID, LastUsedAt: &stepTime}); err != nil {
			return false, fmt.Errorf("service: record factor use: %w", err)
		}
		return true, nil
	}
	return false, nil
}

type storedRecoveryCode struct {
	Hash string `json:"h"`
	Used bool   `json:"u,omitempty"`
}

func recoveryAAD(factorID uuid.UUID) []byte {
	return []byte("mfa_factors:recovery:" + factorID.String())
}

var recoveryAlphabet = base32.NewEncoding("ABCDEFGHJKLMNPQRSTUVWXYZ23456789").WithPadding(base32.NoPadding)

// normaliseRecoveryCode makes user-typed codes comparable: case, dashes and
// spaces do not matter.
func normaliseRecoveryCode(code string) string {
	return strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(code)))
}

// newRecoveryCodes returns display codes (xxxx-xxxx-xxxx-xxxx, 80 bits) and
// their stored form.
func newRecoveryCodes() (display []string, stored []storedRecoveryCode) {
	for range recoveryCodeCount {
		buf := make([]byte, 10)
		if _, err := rand.Read(buf); err != nil {
			panic("service: crypto/rand failed: " + err.Error())
		}
		raw := recoveryAlphabet.EncodeToString(buf)
		groups := make([]string, 0, recoveryCodeGroups)
		for i := 0; i < len(raw); i += 4 {
			groups = append(groups, raw[i:i+4])
		}
		display = append(display, strings.ToLower(strings.Join(groups, "-")))
		stored = append(stored, storedRecoveryCode{Hash: hex.EncodeToString(secrettoken.Hash(raw))})
	}
	return display, stored
}

func (s *Service) sealRecoveryCodes(ctx context.Context, factorID uuid.UUID, codes []storedRecoveryCode) ([]byte, error) {
	raw, err := json.Marshal(codes)
	if err != nil {
		return nil, err
	}
	return s.Sealer.Seal(ctx, raw, recoveryAAD(factorID))
}

// replaceRecoveryCodes discards any existing codes and stores a new set.
func (s *Service) replaceRecoveryCodes(ctx context.Context, q *dbgen.Queries, userID uuid.UUID) ([]string, error) {
	if err := q.DeleteMfaFactorsByType(ctx, dbgen.DeleteMfaFactorsByTypeParams{UserID: userID, Type: FactorRecoveryCodes}); err != nil {
		return nil, fmt.Errorf("service: delete recovery codes: %w", err)
	}
	display, stored := newRecoveryCodes()
	id := newID()
	sealed, err := s.sealRecoveryCodes(ctx, id, stored)
	if err != nil {
		return nil, err
	}
	now := s.now()
	if _, err := q.CreateMfaFactor(ctx, dbgen.CreateMfaFactorParams{
		ID: id, UserID: userID, Type: FactorRecoveryCodes, SecretEncrypted: sealed, VerifiedAt: &now, Now: now,
	}); err != nil {
		return nil, fmt.Errorf("service: store recovery codes: %w", err)
	}
	return display, nil
}

// useRecoveryCode accepts each code once.
func (s *Service) useRecoveryCode(ctx context.Context, t *txScope, userID uuid.UUID, code string) (bool, error) {
	factors, err := t.q.ListVerifiedMfaFactorsForUpdate(ctx, dbgen.ListVerifiedMfaFactorsForUpdateParams{UserID: userID, Type: FactorRecoveryCodes})
	if err != nil {
		return false, fmt.Errorf("service: load recovery codes: %w", err)
	}
	candidate := secrettoken.Hash(normaliseRecoveryCode(code))
	for _, f := range factors {
		raw, err := s.Sealer.Open(ctx, f.SecretEncrypted, recoveryAAD(f.ID))
		if err != nil {
			return false, fmt.Errorf("service: decrypt recovery codes: %w", err)
		}
		var codes []storedRecoveryCode
		if err := json.Unmarshal(raw, &codes); err != nil {
			return false, fmt.Errorf("service: decode recovery codes: %w", err)
		}
		// Compare against every code so timing does not reveal the position.
		match := -1
		for i, c := range codes {
			want, _ := hex.DecodeString(c.Hash)
			if secrettoken.Equal(want, candidate) && !c.Used {
				match = i
			}
		}
		if match < 0 {
			continue
		}
		codes[match].Used = true
		sealed, err := s.sealRecoveryCodes(ctx, f.ID, codes)
		if err != nil {
			return false, err
		}
		now := s.now()
		if err := t.q.UpdateMfaFactorSecret(ctx, dbgen.UpdateMfaFactorSecretParams{ID: f.ID, SecretEncrypted: sealed, LastUsedAt: &now}); err != nil {
			return false, fmt.Errorf("service: mark recovery code used: %w", err)
		}
		return true, nil
	}
	return false, nil
}

// ListFactors returns the caller's MFA factors, without secrets.
func (s *Service) ListFactors(ctx context.Context, userID uuid.UUID) ([]dbgen.MfaFactor, error) {
	factors, err := s.q.ListMfaFactors(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("service: list factors: %w", err)
	}
	return factors, nil
}

// TOTPEnrollment is the one-time view of a new authenticator secret.
type TOTPEnrollment struct {
	FactorID   uuid.UUID
	Secret     string
	OTPAuthURI string
}

// EnrollTOTP creates an unverified TOTP factor (AUTH-10). It protects
// nothing until ConfirmTOTP proves the user's app produces valid codes.
func (s *Service) EnrollTOTP(ctx context.Context, meta RequestMeta, p *Principal, name string) (*TOTPEnrollment, error) {
	if err := forbidImpersonation(p); err != nil {
		return nil, err
	}
	return s.enrollTOTP(ctx, meta, p.User, name)
}

func (s *Service) enrollTOTP(ctx context.Context, meta RequestMeta, user dbgen.User, name string) (*TOTPEnrollment, error) {
	if err := s.allow(ctx, "mfa:enroll", user.ID.String(), 10, 10*time.Minute); err != nil {
		return nil, err
	}
	if len(name) > 100 {
		return nil, validationError(FieldError{Field: "name", Message: "That name is too long."})
	}
	n, err := s.q.CountVerifiedTotpFactors(ctx, user.ID)
	if err != nil {
		return nil, fmt.Errorf("service: count factors: %w", err)
	}
	if n >= maxTOTPFactors {
		return nil, newError(http.StatusConflict, "too_many_factors", "Remove an authenticator app before adding another.")
	}

	secret := make([]byte, totpSecretBytes)
	if _, err := rand.Read(secret); err != nil {
		return nil, fmt.Errorf("service: generate TOTP secret: %w", err)
	}
	encoded := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret)
	id := newID()
	sealed, err := s.Sealer.Seal(ctx, secret, totpAAD(id))
	clear(secret)
	if err != nil {
		return nil, err
	}
	err = s.inTx(ctx, func(t *txScope) error {
		// Abandoned enrollments are replaced rather than accumulated.
		if err := t.q.DeleteUnverifiedTotpFactors(ctx, user.ID); err != nil {
			return fmt.Errorf("service: clear pending factors: %w", err)
		}
		_, err := t.q.CreateMfaFactor(ctx, dbgen.CreateMfaFactorParams{
			ID: id, UserID: user.ID, Type: FactorTOTP, SecretEncrypted: sealed, Name: strPtr(name), Now: s.now(),
		})
		if err != nil {
			return fmt.Errorf("service: store factor: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.audit(ctx, meta, auditEntry{Actor: userActor(user.ID), Action: "mfa.enrollment_started", TargetType: "user", TargetID: user.ID.String()})

	issuer := "Og-Auth"
	if u, err := url.Parse(s.Config.Issuer()); err == nil && u.Hostname() != "" {
		issuer = u.Hostname()
	}
	uri := url.URL{
		Scheme: "otpauth", Host: "totp", Path: "/" + issuer + ":" + user.Email,
		RawQuery: url.Values{"secret": {encoded}, "issuer": {issuer}, "algorithm": {"SHA1"}, "digits": {"6"}, "period": {"30"}}.Encode(),
	}
	return &TOTPEnrollment{FactorID: id, Secret: encoded, OTPAuthURI: uri.String()}, nil
}

// ConfirmTOTP activates a pending TOTP factor. The first time a user turns
// MFA on it also returns their recovery codes.
func (s *Service) ConfirmTOTP(ctx context.Context, meta RequestMeta, p *Principal, factorID uuid.UUID, code string) (dbgen.MfaFactor, []string, error) {
	if err := forbidImpersonation(p); err != nil {
		return dbgen.MfaFactor{}, nil, err
	}
	var factor dbgen.MfaFactor
	var recovery []string
	err := s.inTx(ctx, func(t *txScope) (err error) {
		factor, recovery, err = s.confirmTOTPTx(ctx, t, meta, p.User, factorID, code)
		if err != nil {
			return err
		}
		// The user just proved possession, so this session now counts as MFA.
		amr := slices.Clone(p.Session.Amr)
		for _, m := range []string{amrMFA, amrOTP} {
			if !slices.Contains(amr, m) {
				amr = append(amr, m)
			}
		}
		if err := t.q.SetSessionAmr(ctx, dbgen.SetSessionAmrParams{ID: p.Session.ID, Amr: amr}); err != nil {
			return fmt.Errorf("service: update session amr: %w", err)
		}
		return nil
	})
	return factor, recovery, err
}

// confirmTOTPTx activates a pending TOTP factor of user, returning
// recovery codes when it is the user's first second factor.
func (s *Service) confirmTOTPTx(ctx context.Context, t *txScope, meta RequestMeta, user dbgen.User, factorID uuid.UUID, code string) (dbgen.MfaFactor, []string, error) {
	if err := s.allow(ctx, "mfa:user", user.ID.String(), 10, 5*time.Minute); err != nil {
		return dbgen.MfaFactor{}, nil, err
	}
	var factor dbgen.MfaFactor
	var recovery []string
	err := func() error {
		pending, err := t.q.GetMfaFactorForUpdate(ctx, dbgen.GetMfaFactorForUpdateParams{ID: factorID, UserID: user.ID})
		if notFound(err) || (err == nil && (pending.Type != FactorTOTP || pending.VerifiedAt != nil)) {
			return ErrNotFound
		} else if err != nil {
			return fmt.Errorf("service: load factor: %w", err)
		}
		ok, err := s.checkTOTP(ctx, t.q, pending, code)
		if err != nil {
			return err
		}
		if !ok {
			return newError(http.StatusBadRequest, "invalid_mfa_code", "That code is incorrect. Check your authenticator app and try again.")
		}
		counts, err := t.q.CountSecondFactors(ctx, user.ID)
		if err != nil {
			return fmt.Errorf("service: count factors: %w", err)
		}
		before := counts.Totp + counts.Webauthn
		now := s.now()
		factor, err = t.q.MarkMfaFactorVerified(ctx, dbgen.MarkMfaFactorVerifiedParams{ID: factorID, Now: &now})
		if err != nil {
			return fmt.Errorf("service: verify factor: %w", err)
		}
		if before == 0 {
			if recovery, err = s.replaceRecoveryCodes(ctx, t.q, user.ID); err != nil {
				return err
			}
		}
		t.emit(ctx, EventMFAEnrolled, map[string]any{"user_id": user.ID, "factor_id": factorID, "type": FactorTOTP})
		t.onCommit(func(ctx context.Context) {
			s.audit(ctx, meta, auditEntry{Actor: userActor(user.ID), Action: "mfa.enrolled", TargetType: "user",
				TargetID: user.ID.String(), Details: map[string]any{"type": FactorTOTP, "factor_id": factorID}})
		})
		return s.Email.EnqueueEmail(ctx, t.tx, user.Email, ogmail.KindMFAChanged,
			ogmail.Data{AppName: s.appNameFor(ctx, t.q, user.ID), Detail: "An authenticator app was added to your account for two-step verification."})
	}()
	return factor, recovery, err
}

// RegenerateRecoveryCodes replaces the caller's recovery codes.
func (s *Service) RegenerateRecoveryCodes(ctx context.Context, meta RequestMeta, p *Principal) ([]string, error) {
	if err := s.requireRecentAuth(p); err != nil {
		return nil, err
	}
	var codes []string
	err := s.inTx(ctx, func(t *txScope) error {
		counts, err := t.q.CountSecondFactors(ctx, p.User.ID)
		if err != nil {
			return fmt.Errorf("service: count factors: %w", err)
		}
		if counts.Totp+counts.Webauthn == 0 {
			return newError(http.StatusConflict, "mfa_not_enabled", "Set up an authenticator app or passkey first.")
		}
		codes, err = s.replaceRecoveryCodes(ctx, t.q, p.User.ID)
		if err != nil {
			return err
		}
		t.onCommit(func(ctx context.Context) {
			s.audit(ctx, meta, auditEntry{Actor: userActor(p.User.ID), Action: "mfa.recovery_codes_regenerated", TargetType: "user", TargetID: p.User.ID.String()})
		})
		return nil
	})
	return codes, err
}

// DeleteFactor removes one of the caller's factors. Removing the last
// authenticator turns MFA off and discards the recovery codes. Other
// sessions are signed out either way (REV-3).
func (s *Service) DeleteFactor(ctx context.Context, meta RequestMeta, p *Principal, factorID uuid.UUID) error {
	if err := s.requireRecentAuth(p); err != nil {
		return err
	}
	return s.inTx(ctx, func(t *txScope) error {
		return s.removeFactorsTx(ctx, t, meta, p.User, &factorID, &p.Session.ID, userActor(p.User.ID))
	})
}

// removeFactorsTx deletes one factor, or all of them when factorID is nil
// (admin MFA reset).
func (s *Service) removeFactorsTx(ctx context.Context, t *txScope, meta RequestMeta, user dbgen.User, factorID, keepSession *uuid.UUID, actor Actor) error {
	if factorID != nil {
		f, err := t.q.GetMfaFactorForUpdate(ctx, dbgen.GetMfaFactorForUpdateParams{ID: *factorID, UserID: user.ID})
		if notFound(err) || (err == nil && f.Type == FactorRecoveryCodes) {
			return ErrNotFound // recovery codes are managed as a set, not deleted individually
		} else if err != nil {
			return fmt.Errorf("service: load factor: %w", err)
		}
		if _, err := t.q.DeleteMfaFactor(ctx, dbgen.DeleteMfaFactorParams{ID: *factorID, UserID: user.ID}); err != nil {
			return fmt.Errorf("service: delete factor: %w", err)
		}
	} else {
		// A full reset (lost device): authenticator apps and passkeys.
		for _, typ := range []string{FactorTOTP, FactorWebAuthn} {
			if err := t.q.DeleteMfaFactorsByType(ctx, dbgen.DeleteMfaFactorsByTypeParams{UserID: user.ID, Type: typ}); err != nil {
				return fmt.Errorf("service: delete factors: %w", err)
			}
		}
	}
	counts, err := t.q.CountSecondFactors(ctx, user.ID)
	if err != nil {
		return fmt.Errorf("service: count factors: %w", err)
	}
	remaining := counts.Totp + counts.Webauthn
	if remaining == 0 {
		if err := t.q.DeleteMfaFactorsByType(ctx, dbgen.DeleteMfaFactorsByTypeParams{UserID: user.ID, Type: FactorRecoveryCodes}); err != nil {
			return fmt.Errorf("service: delete recovery codes: %w", err)
		}
	}
	t.emit(ctx, EventMFARemoved, map[string]any{"user_id": user.ID, "mfa_still_enabled": remaining > 0})
	t.onCommit(func(ctx context.Context) {
		s.audit(ctx, meta, auditEntry{Actor: actor, Action: "mfa.removed", TargetType: "user", TargetID: user.ID.String(),
			Details: map[string]any{"mfa_still_enabled": remaining > 0}})
	})
	detail := "An authenticator app was removed from your account."
	if remaining == 0 {
		detail = "Two-step verification was turned off for your account."
	}
	if err := s.Email.EnqueueEmail(ctx, t.tx, user.Email, ogmail.KindMFAChanged, ogmail.Data{AppName: s.appNameFor(ctx, t.q, user.ID), Detail: detail}); err != nil {
		return err
	}
	return s.revokeUserSessionsTx(ctx, t, meta, user.ID, keepSession, ReasonPolicy, actor)
}

// MFAEnabled reports whether the user has a verified second factor.
func (s *Service) MFAEnabled(ctx context.Context, userID uuid.UUID) (bool, error) {
	counts, err := s.q.CountSecondFactors(ctx, userID)
	if err != nil {
		return false, fmt.Errorf("service: count factors: %w", err)
	}
	return counts.Totp+counts.Webauthn > 0, nil
}
