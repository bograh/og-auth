package service

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/og-auth/og-auth/server/internal/db/dbgen"
	ogmail "github.com/og-auth/og-auth/server/internal/mail"
	"github.com/og-auth/og-auth/server/internal/secrettoken"
	"github.com/og-auth/og-auth/server/internal/sms"
)

// One-time sign-in codes by email or SMS (AUTH-5).
//
// Requesting a code returns an opaque code_token whatever happens, so the
// answer never reveals whether an account exists. The code is bound to that
// token: guessing needs both, and each token allows five tries in ten
// minutes. SMS codes go only to numbers an account has verified, which also
// stops the endpoint being used to send texts to arbitrary numbers.

const (
	codeTTL          = 10 * time.Minute
	codeTries        = 5
	amrSMS           = "sms"
	codePurposeSign  = "sign_in"
	codePurposePhone = "phone_verify"
)

var (
	errInvalidCode    = newError(http.StatusUnauthorized, "invalid_code", "That code is incorrect or has expired.")
	errSMSUnavailable = newError(http.StatusServiceUnavailable, "sms_unavailable", "Text messages aren’t available. Use another way to sign in.")
	errSMSCountry     = newError(http.StatusUnprocessableEntity, "sms_country_not_allowed", "Text messages can't be sent to numbers in this country. Use your email instead.")
	errBadPhone       = validationError(FieldError{Field: "phone", Message: "Enter the number in international form, e.g. +233241234567."})
)

// codeState is what a code_token stands for.
type codeState struct {
	Purpose   string     `json:"p"`
	ProjectID uuid.UUID  `json:"pr"`
	AppID     uuid.UUID  `json:"a"`
	Channel   string     `json:"c"` // email or sms
	Dest      string     `json:"d"`
	UserID    *uuid.UUID `json:"u,omitempty"`
	CodeHash  []byte     `json:"h,omitempty"` // empty: nothing was sent, no code can match
	Tries     int        `json:"t"`
}

func codeKey(token string) string { return "code:" + string(secrettoken.Hash(token)) }

// newCode returns six uniformly random digits.
func newCode() string {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		panic(err) // crypto/rand does not fail on supported platforms
	}
	return fmt.Sprintf("%06d", n.Int64())
}

func (s *Service) storeCode(ctx context.Context, st codeState) (string, error) {
	token, _ := secrettoken.NewOpaque()
	raw, _ := json.Marshal(st)
	if err := s.Redis.Set(ctx, codeKey(token), raw, codeTTL).Err(); err != nil {
		return "", errMFAUnavailable
	}
	return token, nil
}

// RequestSignInCode sends a sign-in code to an email address or a verified
// phone number and returns the code_token to verify it with.
func (s *Service) RequestSignInCode(ctx context.Context, meta RequestMeta, appID uuid.UUID, rawEmail, phone string) (string, error) {
	if err := s.allowIP(ctx, "code", meta, 10); err != nil {
		return "", err
	}
	if s.Redis == nil {
		return "", errMFAUnavailable
	}
	if (rawEmail == "") == (phone == "") {
		return "", validationError(FieldError{Field: "email", Message: "Send either email or phone."})
	}
	ctx, app, err := s.enterApp(ctx, appID)
	if err != nil {
		return "", err
	}
	st := codeState{Purpose: codePurposeSign, ProjectID: app.ProjectID, AppID: app.ID}
	code := newCode()

	if rawEmail != "" {
		email, ok := normalizeEmail(rawEmail)
		if !ok {
			return "", validationError(FieldError{Field: "email", Message: "Enter a valid email address."})
		}
		st.Channel, st.Dest = "email", email
		if err := s.refuseIfSSOEnforced(ctx, meta, app.ProjectID, email); err != nil {
			return "", err
		}
		if err := s.allow(ctx, "code:dest", acctKey(ctx, email), 5, codeTTL); err != nil {
			return s.storeCode(ctx, st) // throttled quietly: a token, but no code
		}
		user, err := s.q.GetLiveUserByEmail(ctx, dbgen.GetLiveUserByEmailParams{ProjectID: app.ProjectID, Email: email})
		switch {
		case err == nil && (user.Status == statusDisabled || user.Status == statusLocked):
			return s.storeCode(ctx, st)
		case err == nil:
			st.UserID = &user.ID
		case !notFound(err):
			return "", fmt.Errorf("service: look up user: %w", err)
		}
		st.CodeHash = secrettoken.Hash(code)
		token, err := s.storeCode(ctx, st)
		if err != nil {
			return "", err
		}
		err = s.inTx(ctx, func(t *txScope) error {
			return s.Email.EnqueueEmail(ctx, t.tx, email, ogmail.KindSignInCode, ogmail.Data{AppName: app.Name, Detail: code, ExpiresIn: "10 minutes"})
		})
		return token, err
	}

	if _, off := s.SMS.(sms.Discard); off || s.SMS == nil {
		return "", errSMSUnavailable
	}
	if !sms.E164.MatchString(phone) {
		return "", errBadPhone
	}
	if !sms.Allowed(phone, s.Config.SMS.SMSPrefixes()) {
		return "", errSMSCountry
	}
	st.Channel, st.Dest = "sms", phone
	if err := s.allow(ctx, "code:dest", limitKey(app.ProjectID.String(), phone), 5, codeTTL); err != nil {
		return s.storeCode(ctx, st)
	}
	user, err := s.q.GetUserByVerifiedPhone(ctx, dbgen.GetUserByVerifiedPhoneParams{ProjectID: app.ProjectID, Phone: &phone})
	if notFound(err) || (err == nil && user.Status != statusActive) {
		return s.storeCode(ctx, st) // no text for unknown numbers
	} else if err != nil {
		return "", fmt.Errorf("service: look up phone: %w", err)
	}
	st.UserID, st.CodeHash = &user.ID, secrettoken.Hash(code)
	token, err := s.storeCode(ctx, st)
	if err != nil {
		return "", err
	}
	s.sendSMS(ctx, phone, fmt.Sprintf("%s is your %s sign-in code. It expires in 10 minutes.", code, app.Name))
	return token, nil
}

func (s *Service) sendSMS(ctx context.Context, to, body string) {
	s.background(ctx, "sms", func(ctx context.Context) error {
		if err := s.SMS.Send(ctx, to, body); err != nil {
			return errors.New("sms not sent: " + err.Error()) // the error never carries the body
		}
		return nil
	})
}

// takeCode checks code against the state behind token. A wrong code uses
// up one of the token's tries; the fifth wrong code, or the right one,
// ends it.
func (s *Service) takeCode(ctx context.Context, token, code, purpose string) (codeState, error) {
	var st codeState
	if s.Redis == nil {
		return st, errMFAUnavailable
	}
	if token == "" || len(token) > 512 || len(code) != 6 {
		return st, errInvalidCode
	}
	key := codeKey(token)
	ttl, _ := s.Redis.PTTL(ctx, key).Result()
	raw, err := s.Redis.GetDel(ctx, key).Bytes()
	if err != nil || json.Unmarshal(raw, &st) != nil || st.Purpose != purpose {
		return st, errInvalidCode
	}
	if len(st.CodeHash) == 0 || !secrettoken.Equal(secrettoken.Hash(code), st.CodeHash) {
		st.Tries++
		if st.Tries < codeTries && ttl > 0 {
			again, _ := json.Marshal(st)
			_ = s.Redis.Set(ctx, key, again, ttl).Err()
		}
		return st, errInvalidCode
	}
	return st, nil
}

// VerifySignInCode signs in with a code. An emailed code to a new address
// creates the account, as a magic link does.
func (s *Service) VerifySignInCode(ctx context.Context, meta RequestMeta, appID uuid.UUID, token, code string) (*SignInResult, error) {
	if err := s.allowIP(ctx, "code:verify", meta, 30); err != nil {
		return nil, err
	}
	ctx, app, err := s.enterApp(ctx, appID)
	if err != nil {
		return nil, err
	}
	st, err := s.takeCode(ctx, token, code, codePurposeSign)
	if err != nil {
		return nil, err
	}
	if st.AppID != app.ID || st.ProjectID != app.ProjectID {
		return nil, errInvalidCode
	}
	var user dbgen.User
	amr := []string{amrEmail}
	if st.Channel == "sms" {
		amr = []string{amrSMS}
		if st.UserID == nil {
			return nil, errInvalidCode
		}
		user, err = s.q.GetUser(ctx, dbgen.GetUserParams{ID: *st.UserID, ProjectID: app.ProjectID})
		// The number must still be this user's verified number.
		if err != nil || user.DeletedAt != nil || user.Phone == nil || *user.Phone != st.Dest || user.PhoneVerifiedAt == nil {
			return nil, errInvalidCode
		}
		if user.Status != statusActive {
			return nil, ErrAccountDisabled
		}
	} else {
		err = s.inTx(ctx, func(t *txScope) error {
			user, err = s.signInByEmailProof(ctx, t, meta, app, st.Dest, st.UserID, "email_code")
			return err
		})
		if err != nil {
			return nil, err
		}
	}
	s.Limiter.Reset(ctx, user.ID.String())
	return s.completeFirstFactor(ctx, meta, user, app, amr)
}

// StartPhoneVerification texts a code to a number the user wants to sign
// in with. Adding a sign-in method needs a recent sign-in.
func (s *Service) StartPhoneVerification(ctx context.Context, meta RequestMeta, p *Principal, phone string) (string, error) {
	if err := s.requireRecentAuth(p); err != nil {
		return "", err
	}
	if _, off := s.SMS.(sms.Discard); off || s.SMS == nil {
		return "", errSMSUnavailable
	}
	if s.Redis == nil {
		return "", errMFAUnavailable
	}
	if !sms.E164.MatchString(phone) {
		return "", errBadPhone
	}
	if !sms.Allowed(phone, s.Config.SMS.SMSPrefixes()) {
		return "", errSMSCountry
	}
	if err := s.allow(ctx, "code:dest", limitKey(p.Session.ProjectID.String(), phone), 5, codeTTL); err != nil {
		return "", err
	}
	code := newCode()
	token, err := s.storeCode(ctx, codeState{
		Purpose: codePurposePhone, ProjectID: p.Session.ProjectID, AppID: p.Session.AppID, Channel: "sms", Dest: phone,
		UserID: &p.User.ID, CodeHash: secrettoken.Hash(code),
	})
	if err != nil {
		return "", err
	}
	s.sendSMS(ctx, phone, fmt.Sprintf("%s is your code to add this number to your account. It expires in 10 minutes.", code))
	s.audit(ctx, meta, auditEntry{Actor: userActor(p.User.ID), Action: "user.phone_verification_sent", TargetType: "user", TargetID: p.User.ID.String()})
	return token, nil
}

// errPhoneInUse: another account already signs in with the number.
var errPhoneInUse = newError(http.StatusConflict, "phone_in_use", "Another account already uses this number.")

// ConfirmPhoneVerification records the number as verified for sign-in.
func (s *Service) ConfirmPhoneVerification(ctx context.Context, meta RequestMeta, p *Principal, token, code string) (dbgen.User, error) {
	st, err := s.takeCode(ctx, token, code, codePurposePhone)
	if err != nil {
		return dbgen.User{}, err
	}
	if st.UserID == nil || *st.UserID != p.User.ID {
		return dbgen.User{}, errInvalidCode
	}
	var user dbgen.User
	err = s.inTx(ctx, func(t *txScope) error {
		now := s.now()
		u, err := t.q.SetUserVerifiedPhone(ctx, dbgen.SetUserVerifiedPhoneParams{ID: p.User.ID, ProjectID: p.Session.ProjectID, Phone: &st.Dest, Now: &now})
		if isUniqueViolation(err) {
			return errPhoneInUse
		} else if err != nil {
			return fmt.Errorf("service: set phone: %w", err)
		}
		user = u
		t.emit(ctx, EventUserUpdated, userPayload(u))
		t.onCommit(func(ctx context.Context) {
			s.audit(ctx, meta, auditEntry{Actor: userActor(u.ID), Action: "user.phone_verified", TargetType: "user", TargetID: u.ID.String()})
		})
		return nil
	})
	return user, err
}
