package service

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"

	"github.com/og-auth/og-auth/server/internal/db/dbgen"
	ogmail "github.com/og-auth/og-auth/server/internal/mail"
	"github.com/og-auth/og-auth/server/internal/secrettoken"
)

// Passkey factor and method names, amr value and limits.
const (
	FactorWebAuthn  = "webauthn"
	MethodWebAuthn  = "webauthn"
	amrHardwareKey  = "hwk"
	webauthnTTL     = 5 * time.Minute
	maxPasskeys     = 10
	purposeRegister = "register"
	purposeLogin    = "login"
	purposeMFA      = "mfa"
)

var (
	errWebAuthnUnavailable = newError(http.StatusServiceUnavailable, "passkeys_unavailable", "Passkeys are temporarily unavailable. Try again shortly.")
	errPasskeyFailed       = newError(http.StatusUnauthorized, "passkey_failed", "That passkey couldn't be verified. Try again.")
)

// webauthnUser adapts a user and their passkeys to the library.
type webauthnUser struct {
	user  dbgen.User
	creds []webauthn.Credential
}

func (u *webauthnUser) WebAuthnID() []byte                         { return u.user.ID[:] }
func (u *webauthnUser) WebAuthnName() string                       { return u.user.Email }
func (u *webauthnUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }
func (u *webauthnUser) WebAuthnDisplayName() string {
	if u.user.DisplayName != nil && *u.user.DisplayName != "" {
		return *u.user.DisplayName
	}
	return u.user.Email
}

// relyingParty builds the WebAuthn verifier. Passkeys may be used from the
// server's own pages and from any app's allowed origins.
func (s *Service) relyingParty(ctx context.Context, q *dbgen.Queries) (*webauthn.WebAuthn, error) {
	origins, err := s.allowedOrigins(ctx, q)
	if err != nil {
		return nil, err
	}
	if u, err := url.Parse(s.Config.Issuer()); err == nil {
		origins = append(origins, u.Scheme+"://"+u.Host)
	}
	if o := s.IssuerOrigin(ctx); o != "" && !slices.Contains(origins, o) {
		origins = append(origins, o) // the project's custom domain
	}
	rp, err := webauthn.New(&webauthn.Config{
		RPID: s.settings(ctx).WebAuthnRPID, RPDisplayName: s.Config.WebAuthn.RPName, RPOrigins: origins,
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey: protocol.ResidentKeyRequirementRequired, UserVerification: protocol.VerificationPreferred,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("service: webauthn config: %w", err)
	}
	return rp, nil
}

type webauthnState struct {
	Purpose string               `json:"p"`
	UserID  *uuid.UUID           `json:"u,omitempty"`
	AppID   *uuid.UUID           `json:"a,omitempty"`
	Name    string               `json:"n,omitempty"`
	AMR     []string             `json:"amr,omitempty"`
	Session webauthn.SessionData `json:"s"`
}

func challengeKey(id string) string {
	return "webauthn:challenge:" + hex.EncodeToString(secrettoken.Hash(id))
}

func (s *Service) saveChallenge(ctx context.Context, st webauthnState) (string, error) {
	if s.Redis == nil {
		return "", errWebAuthnUnavailable
	}
	id, _ := secrettoken.NewOpaque()
	raw, err := json.Marshal(st)
	if err != nil {
		return "", err
	}
	if err := s.Redis.Set(ctx, challengeKey(id), raw, webauthnTTL).Err(); err != nil {
		return "", errWebAuthnUnavailable
	}
	return id, nil
}

// takeChallenge returns the challenge once: a replayed response finds nothing.
func (s *Service) takeChallenge(ctx context.Context, id, purpose string) (*webauthnState, error) {
	if s.Redis == nil {
		return nil, errWebAuthnUnavailable
	}
	if id == "" || len(id) > 512 {
		return nil, errPasskeyFailed
	}
	raw, err := s.Redis.GetDel(ctx, challengeKey(id)).Bytes()
	if err != nil {
		return nil, errPasskeyFailed
	}
	var st webauthnState
	if json.Unmarshal(raw, &st) != nil || st.Purpose != purpose {
		return nil, errPasskeyFailed
	}
	return &st, nil
}

func (s *Service) loadWebAuthnUser(ctx context.Context, q *dbgen.Queries, user dbgen.User) (*webauthnUser, []dbgen.MfaFactor, error) {
	rows, err := q.ListPasskeys(ctx, user.ID)
	if err != nil {
		return nil, nil, fmt.Errorf("service: list passkeys: %w", err)
	}
	wu := &webauthnUser{user: user}
	for _, r := range rows {
		var c webauthn.Credential
		if json.Unmarshal(r.PublicKey, &c) == nil {
			wu.creds = append(wu.creds, c)
		}
	}
	return wu, rows, nil
}

// PasskeyOptions is what the browser passes to navigator.credentials.
type PasskeyOptions struct {
	ChallengeID string
	Options     any
}

// BeginPasskeyRegistration starts adding a passkey to the signed-in account.
func (s *Service) BeginPasskeyRegistration(ctx context.Context, p *Principal, name string) (*PasskeyOptions, error) {
	if err := forbidImpersonation(p); err != nil {
		return nil, err
	}
	return s.beginPasskeyRegistration(ctx, p.User, name)
}

func (s *Service) beginPasskeyRegistration(ctx context.Context, user dbgen.User, name string) (*PasskeyOptions, error) {
	if len(name) > 100 {
		return nil, validationError(FieldError{Field: "name", Message: "That name is too long."})
	}
	rp, err := s.relyingParty(ctx, s.q)
	if err != nil {
		return nil, err
	}
	wu, rows, err := s.loadWebAuthnUser(ctx, s.q, user)
	if err != nil {
		return nil, err
	}
	if len(rows) >= maxPasskeys {
		return nil, newError(http.StatusConflict, "too_many_passkeys", "Remove a passkey before adding another.")
	}
	creation, session, err := rp.BeginRegistration(wu, webauthn.WithExclusions(webauthn.Credentials(wu.creds).CredentialDescriptors()))
	if err != nil {
		return nil, fmt.Errorf("service: begin registration: %w", err)
	}
	id, err := s.saveChallenge(ctx, webauthnState{Purpose: purposeRegister, UserID: &user.ID, Name: name, Session: *session})
	if err != nil {
		return nil, err
	}
	return &PasskeyOptions{ChallengeID: id, Options: creation.Response}, nil
}

// FinishPasskeyRegistration verifies the browser's response and stores the
// passkey. The first second factor on an account also creates recovery codes.
func (s *Service) FinishPasskeyRegistration(ctx context.Context, meta RequestMeta, p *Principal, challengeID string, response json.RawMessage) (dbgen.MfaFactor, []string, error) {
	if err := forbidImpersonation(p); err != nil {
		return dbgen.MfaFactor{}, nil, err
	}
	var factor dbgen.MfaFactor
	var recovery []string
	err := s.inTx(ctx, func(t *txScope) (err error) {
		if factor, recovery, err = s.finishPasskeyRegistrationTx(ctx, t, meta, p.User, challengeID, response); err != nil {
			return err
		}
		// A user-verified passkey was just created and used: this session
		// now counts as two-step verified, as after confirming a TOTP app.
		amr := slices.Clone(p.Session.Amr)
		for _, m := range []string{amrMFA, amrHardwareKey} {
			if !slices.Contains(amr, m) {
				amr = append(amr, m)
			}
		}
		return t.q.SetSessionAmr(ctx, dbgen.SetSessionAmrParams{ID: p.Session.ID, Amr: amr})
	})
	return factor, recovery, err
}

// finishPasskeyRegistrationTx verifies a registration response and stores
// the passkey for user.
func (s *Service) finishPasskeyRegistrationTx(ctx context.Context, t *txScope, meta RequestMeta, user dbgen.User, challengeID string, response json.RawMessage) (dbgen.MfaFactor, []string, error) {
	st, err := s.takeChallenge(ctx, challengeID, purposeRegister)
	if err != nil || st.UserID == nil || *st.UserID != user.ID {
		return dbgen.MfaFactor{}, nil, errPasskeyFailed
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(response)
	if err != nil {
		return dbgen.MfaFactor{}, nil, errPasskeyFailed
	}
	rp, err := s.relyingParty(ctx, t.q)
	if err != nil {
		return dbgen.MfaFactor{}, nil, err
	}
	var factor dbgen.MfaFactor
	var recovery []string
	err = func() error {
		wu, _, err := s.loadWebAuthnUser(ctx, t.q, user)
		if err != nil {
			return err
		}
		cred, err := rp.CreateCredential(wu, st.Session, parsed)
		if err != nil {
			return errPasskeyFailed
		}
		before, err := t.q.CountSecondFactors(ctx, user.ID)
		if err != nil {
			return fmt.Errorf("service: count factors: %w", err)
		}
		record, _ := json.Marshal(cred)
		name := st.Name
		if name == "" {
			name = "Passkey"
		}
		factor, err = t.q.CreatePasskey(ctx, dbgen.CreatePasskeyParams{
			ID: newID(), UserID: user.ID, PublicKey: record, CredentialID: cred.ID,
			SignCount: int64(cred.Authenticator.SignCount), Name: &name, Now: ptrNow(s.now()),
		})
		if isUniqueViolation(err) {
			return newError(http.StatusConflict, "passkey_exists", "This passkey is already registered.")
		} else if err != nil {
			return fmt.Errorf("service: store passkey: %w", err)
		}
		if before.Totp+before.Webauthn == 0 {
			if recovery, err = s.replaceRecoveryCodes(ctx, t.q, user.ID); err != nil {
				return err
			}
		}
		t.emit(ctx, EventMFAEnrolled, map[string]any{"user_id": user.ID, "factor_id": factor.ID, "type": FactorWebAuthn})
		t.onCommit(func(ctx context.Context) {
			s.audit(ctx, meta, auditEntry{Actor: userActor(user.ID), Action: "mfa.enrolled", TargetType: "user",
				TargetID: user.ID.String(), Details: map[string]any{"type": FactorWebAuthn, "factor_id": factor.ID}})
		})
		return s.Email.EnqueueEmail(ctx, t.tx, user.Email, ogmail.KindMFAChanged,
			ogmail.Data{AppName: s.appNameFor(ctx, t.q, user.ID), Detail: "A passkey was added to your account."})
	}()
	return factor, recovery, err
}

// BeginPasskeySignIn starts a passwordless sign-in. The browser lets the
// user pick any passkey for this site, so no email is asked for and none
// is revealed.
func (s *Service) BeginPasskeySignIn(ctx context.Context, meta RequestMeta, appID uuid.UUID) (*PasskeyOptions, error) {
	if err := s.allowIP(ctx, "passkey", meta, 30); err != nil {
		return nil, err
	}
	ctx, _, err := s.enterApp(ctx, appID)
	if err != nil {
		return nil, err
	}
	rp, err := s.relyingParty(ctx, s.q)
	if err != nil {
		return nil, err
	}
	assertion, session, err := rp.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationPreferred))
	if err != nil {
		return nil, fmt.Errorf("service: begin login: %w", err)
	}
	id, err := s.saveChallenge(ctx, webauthnState{Purpose: purposeLogin, AppID: &appID, Session: *session})
	if err != nil {
		return nil, err
	}
	return &PasskeyOptions{ChallengeID: id, Options: assertion.Response}, nil
}

// verifyAssertion checks an assertion against the user's passkeys and
// records the new signature counter. It returns whether the authenticator
// verified the user (biometric or PIN).
func (s *Service) verifyAssertion(ctx context.Context, t *txScope, rp *webauthn.WebAuthn, user dbgen.User, session webauthn.SessionData, parsed *protocol.ParsedCredentialAssertionData) (bool, error) {
	wu, rows, err := s.loadWebAuthnUser(ctx, t.q, user)
	if err != nil {
		return false, err
	}
	cred, err := rp.ValidateLogin(wu, session, parsed)
	if err != nil {
		return false, errPasskeyFailed
	}
	// A counter that went backwards suggests a cloned authenticator.
	if cred.Authenticator.CloneWarning {
		s.Logger.WarnContext(ctx, "passkey signature counter went backwards; possible cloned authenticator", "user_id", user.ID)
		return false, errPasskeyFailed
	}
	idx := slices.IndexFunc(rows, func(r dbgen.MfaFactor) bool { return bytes.Equal(r.CredentialID, cred.ID) })
	if idx < 0 {
		return false, errPasskeyFailed
	}
	record, _ := json.Marshal(cred)
	if err := t.q.UpdatePasskeyUse(ctx, dbgen.UpdatePasskeyUseParams{ID: rows[idx].ID, PublicKey: record, SignCount: int64(cred.Authenticator.SignCount), Now: ptrNow(s.now())}); err != nil {
		return false, fmt.Errorf("service: record passkey use: %w", err)
	}
	return cred.Flags.UserVerified, nil
}

func ptrNow(t time.Time) *time.Time { return &t }

// FinishPasskeySignIn verifies a passkey assertion and signs the user in.
// A passkey that verified the user (biometric or PIN) is two factors on
// its own; otherwise any other second factor is still asked for.
func (s *Service) FinishPasskeySignIn(ctx context.Context, meta RequestMeta, challengeID string, response json.RawMessage) (*SignInResult, error) {
	if err := s.allowIP(ctx, "passkey", meta, 30); err != nil {
		return nil, err
	}
	st, err := s.takeChallenge(ctx, challengeID, purposeLogin)
	if err != nil || st.AppID == nil {
		return nil, errPasskeyFailed
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(response)
	if err != nil {
		return nil, errPasskeyFailed
	}
	ctx, app, err := s.enterApp(ctx, *st.AppID)
	if err != nil {
		return nil, err
	}
	rp, err := s.relyingParty(ctx, s.q)
	if err != nil {
		return nil, err
	}
	var user dbgen.User
	var userVerified bool
	err = s.inTx(ctx, func(t *txScope) error {
		factor, err := t.q.GetPasskeyByCredentialID(ctx, dbgen.GetPasskeyByCredentialIDParams{CredentialID: parsed.RawID, ProjectID: mustProject(ctx)})
		if err != nil {
			return errPasskeyFailed
		}
		// The authenticator's user handle must name the passkey's owner.
		if len(parsed.Response.UserHandle) > 0 && !bytes.Equal(parsed.Response.UserHandle, factor.UserID[:]) {
			return errPasskeyFailed
		}
		if user, err = t.q.GetUser(ctx, dbgen.GetUserParams{ID: factor.UserID, ProjectID: mustProject(ctx)}); err != nil {
			return errPasskeyFailed
		}
		session := st.Session
		session.UserID = user.ID[:]
		session.AllowedCredentialIDs = [][]byte{factor.CredentialID}
		userVerified, err = s.verifyAssertion(ctx, t, rp, user, session, parsed)
		return err
	})
	if err != nil {
		s.audit(ctx, meta, auditEntry{Actor: anonymous, Action: "signin.passkey", Result: resultFailure})
		return nil, err
	}
	switch user.Status {
	case statusDisabled, statusLocked:
		return nil, ErrAccountDisabled
	case "deleted":
		return nil, errPasskeyFailed
	}
	amr := []string{amrHardwareKey}
	if err := s.refuseIfSSOEnforced(ctx, meta, user.ProjectID, user.Email); err != nil {
		return nil, err
	}
	if userVerified {
		amr = append(amr, amrMFA)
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
	return s.completeFirstFactor(ctx, meta, user, app, amr)
}

// BeginPasskeyMFA issues a challenge for using a passkey as the second step
// of a sign-in that is waiting on MFA.
func (s *Service) BeginPasskeyMFA(ctx context.Context, mfaToken string) (*PasskeyOptions, error) {
	if s.Redis == nil {
		return nil, errMFAUnavailable
	}
	raw, err := s.Redis.Get(ctx, mfaKey(mfaToken)).Bytes()
	if err != nil {
		return nil, ErrInvalidMFA
	}
	var state mfaChallengeState
	if json.Unmarshal(raw, &state) != nil {
		return nil, ErrInvalidMFA
	}
	app, err := s.q.GetApp(ctx, state.AppID)
	if err != nil {
		return nil, ErrInvalidMFA
	}
	ctx = WithProject(ctx, app.ProjectID)
	user, err := s.q.GetUser(ctx, dbgen.GetUserParams{ID: state.UserID, ProjectID: app.ProjectID})
	if err != nil {
		return nil, ErrInvalidMFA
	}
	rp, err := s.relyingParty(ctx, s.q)
	if err != nil {
		return nil, err
	}
	wu, _, err := s.loadWebAuthnUser(ctx, s.q, user)
	if err != nil {
		return nil, err
	}
	if len(wu.creds) == 0 {
		return nil, newError(http.StatusBadRequest, "no_passkeys", "This account has no passkeys.")
	}
	assertion, session, err := rp.BeginLogin(wu)
	if err != nil {
		return nil, fmt.Errorf("service: begin login: %w", err)
	}
	id, err := s.saveChallenge(ctx, webauthnState{Purpose: purposeMFA, UserID: &user.ID, Session: *session})
	if err != nil {
		return nil, err
	}
	return &PasskeyOptions{ChallengeID: id, Options: assertion.Response}, nil
}

// checkPasskeyFactor verifies a passkey used as a second factor. code is
// "<challenge id>.<credential JSON>" as sent by the SDKs.
func (s *Service) checkPasskeyFactor(ctx context.Context, t *txScope, userID uuid.UUID, challengeID string, response json.RawMessage) (bool, error) {
	st, err := s.takeChallenge(ctx, challengeID, purposeMFA)
	if err != nil || st.UserID == nil || *st.UserID != userID {
		return false, nil //nolint:nilerr // an invalid challenge is a wrong answer
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(response)
	if err != nil {
		return false, nil //nolint:nilerr // malformed response is a wrong answer
	}
	rp, err := s.relyingParty(ctx, t.q)
	if err != nil {
		return false, err
	}
	user, err := t.q.GetUser(ctx, dbgen.GetUserParams{ID: userID, ProjectID: mustProject(ctx)})
	if err != nil {
		return false, err
	}
	if _, err := s.verifyAssertion(ctx, t, rp, user, st.Session, parsed); err != nil {
		var se *Error
		if errors.As(err, &se) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}
