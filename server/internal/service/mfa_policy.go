package service

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	"github.com/og-auth/og-auth/server/internal/db/dbgen"
	"github.com/og-auth/og-auth/server/internal/secrettoken"
)

// MFA policies (AUTH-11). Two-step verification is required when the app
// requires it, or when a role or organization of the user's does. A user
// caught by a policy who has no second factor gets an enrollment challenge
// instead of tokens: no session exists until a factor is confirmed, so
// there is no half-privileged token for anyone to misuse.

// App MFA policies.
const (
	MFAPolicyOptional = "optional"
	MFAPolicyRequired = "required"
)

const (
	mfaEnrollmentTTL   = 15 * time.Minute
	mfaEnrollmentTries = 5
)

// MFAEnrollmentChallenge is returned by sign-in when a policy requires a
// second factor that the user has not set up.
type MFAEnrollmentChallenge struct {
	Token string
}

type mfaEnrollmentState struct {
	UserID   uuid.UUID  `json:"u"`
	AppID    uuid.UUID  `json:"a"`
	AMR      []string   `json:"amr"`
	FactorID *uuid.UUID `json:"f,omitempty"`
	Tries    int        `json:"t"`
}

var (
	// ErrMFAPolicy ends a session that a policy now requires to be
	// two-step verified. Signing in again leads to enrollment.
	ErrMFAPolicy = newError(http.StatusUnauthorized, "mfa_required",
		"Two-step verification is now required for your account. Sign in again to set it up.")
	errInvalidEnrollment = newError(http.StatusUnauthorized, "invalid_mfa_token",
		"This sign-in has expired. Start again.")
)

func mfaEnrollmentKey(token string) string {
	return "mfaenrol:" + hex.EncodeToString(secrettoken.Hash(token))
}

// mfaRequired reports whether a policy requires user to use two-step
// verification in app.
func (s *Service) mfaRequired(ctx context.Context, q *dbgen.Queries, user dbgen.User, app dbgen.App) (bool, error) {
	if app.MfaPolicy == MFAPolicyRequired {
		return true, nil
	}
	required, err := q.UserRequiresMFA(ctx, dbgen.UserRequiresMFAParams{ProjectID: user.ProjectID, UserID: user.ID})
	if err != nil {
		return false, fmt.Errorf("service: check MFA policy: %w", err)
	}
	return required != nil && *required, nil
}

func (s *Service) newMFAEnrollment(ctx context.Context, user dbgen.User, app dbgen.App, amr []string) (*MFAEnrollmentChallenge, error) {
	if s.Redis == nil {
		return nil, errMFAUnavailable
	}
	token, _ := secrettoken.NewOpaque()
	raw, _ := json.Marshal(mfaEnrollmentState{UserID: user.ID, AppID: app.ID, AMR: amr})
	if err := s.Redis.Set(ctx, mfaEnrollmentKey(token), raw, mfaEnrollmentTTL).Err(); err != nil {
		s.Logger.ErrorContext(ctx, "mfa enrollment could not be stored", "err", err)
		return nil, errMFAUnavailable // fail closed: never skip the policy
	}
	return &MFAEnrollmentChallenge{Token: token}, nil
}

// loadEnrollment reads the enrollment state and the user and app it names.
// The state stays in Redis: the token is used twice (start, confirm).
func (s *Service) loadEnrollment(ctx context.Context, token string) (mfaEnrollmentState, dbgen.User, dbgen.App, context.Context, error) {
	var state mfaEnrollmentState
	if s.Redis == nil {
		return state, dbgen.User{}, dbgen.App{}, ctx, errMFAUnavailable
	}
	if token == "" || len(token) > 512 {
		return state, dbgen.User{}, dbgen.App{}, ctx, errInvalidEnrollment
	}
	raw, err := s.Redis.Get(ctx, mfaEnrollmentKey(token)).Bytes()
	if err != nil || json.Unmarshal(raw, &state) != nil {
		return state, dbgen.User{}, dbgen.App{}, ctx, errInvalidEnrollment
	}
	app, err := s.q.GetApp(ctx, state.AppID)
	if err != nil {
		return state, dbgen.User{}, dbgen.App{}, ctx, errInvalidEnrollment
	}
	ctx = WithProject(ctx, app.ProjectID)
	user, err := s.q.GetUser(ctx, dbgen.GetUserParams{ID: state.UserID, ProjectID: app.ProjectID})
	if err != nil || user.Status != "active" {
		return state, dbgen.User{}, dbgen.App{}, ctx, errInvalidEnrollment
	}
	return state, user, app, ctx, nil
}

// BeginRequiredMFAEnrollment creates a pending authenticator-app factor for
// the user named by an enrollment challenge.
func (s *Service) BeginRequiredMFAEnrollment(ctx context.Context, meta RequestMeta, token, name string) (*TOTPEnrollment, error) {
	if err := s.allowIP(ctx, "mfa", meta, 20); err != nil {
		return nil, err
	}
	state, user, _, ctx, err := s.loadEnrollment(ctx, token)
	if err != nil {
		return nil, err
	}
	enrollment, err := s.enrollTOTP(ctx, meta, user, name)
	if err != nil {
		return nil, err
	}
	// Only the factor started with this challenge can complete it.
	state.FactorID = &enrollment.FactorID
	raw, _ := json.Marshal(state)
	if err := s.Redis.SetArgs(ctx, mfaEnrollmentKey(token), raw, redis.SetArgs{KeepTTL: true, Mode: "XX"}).Err(); err != nil {
		return nil, errMFAUnavailable
	}
	return enrollment, nil
}

// CompleteRequiredMFAEnrollment confirms the factor and starts a session
// that counts as two-step verified.
func (s *Service) CompleteRequiredMFAEnrollment(ctx context.Context, meta RequestMeta, token string, factorID uuid.UUID, code string) (*Tokens, []string, error) {
	if err := s.allowIP(ctx, "mfa", meta, 20); err != nil {
		return nil, nil, err
	}
	state, user, app, ctx, err := s.loadEnrollment(ctx, token)
	if err != nil {
		return nil, nil, err
	}
	if state.FactorID == nil || *state.FactorID != factorID {
		return nil, nil, ErrNotFound
	}
	key := mfaEnrollmentKey(token)
	ttl, _ := s.Redis.PTTL(ctx, key).Result()
	// Claim the challenge so it completes once, even under parallel calls.
	if n, err := s.Redis.Del(ctx, key).Result(); err != nil || n != 1 {
		return nil, nil, errInvalidEnrollment
	}
	var tokens *Tokens
	var recovery []string
	err = s.inTx(ctx, func(t *txScope) (err error) {
		ctx := t.enter(ctx, app.ProjectID)
		if _, recovery, err = s.confirmTOTPTx(ctx, t, meta, user, factorID, code); err != nil {
			return err
		}
		amr := append(slices.Clone(state.AMR), amrMFA, amrOTP)
		tokens, err = s.startSession(ctx, t, user, app, amr, meta)
		return err
	})
	if err != nil {
		// A wrong code leaves the challenge usable, within its budget.
		if state.Tries++; state.Tries < mfaEnrollmentTries && ttl > time.Second {
			if again, mErr := json.Marshal(state); mErr == nil {
				s.Redis.Set(context.WithoutCancel(ctx), key, again, ttl)
			}
		}
		return nil, nil, err
	}
	return tokens, recovery, nil
}

// BeginRequiredPasskeyEnrollment starts registering a passkey as the
// second factor an enrollment challenge asks for.
func (s *Service) BeginRequiredPasskeyEnrollment(ctx context.Context, meta RequestMeta, token, name string) (*PasskeyOptions, error) {
	if err := s.allowIP(ctx, "mfa", meta, 20); err != nil {
		return nil, err
	}
	_, user, _, ctx, err := s.loadEnrollment(ctx, token)
	if err != nil {
		return nil, err
	}
	return s.beginPasskeyRegistration(ctx, user, name)
}

// CompleteRequiredPasskeyEnrollment stores the passkey and starts a
// session that counts as two-step verified.
func (s *Service) CompleteRequiredPasskeyEnrollment(ctx context.Context, meta RequestMeta, token, challengeID string, response json.RawMessage) (*Tokens, []string, error) {
	if err := s.allowIP(ctx, "mfa", meta, 20); err != nil {
		return nil, nil, err
	}
	state, user, app, ctx, err := s.loadEnrollment(ctx, token)
	if err != nil {
		return nil, nil, err
	}
	// Claim the challenge: it completes once. A failed registration can be
	// retried with a new sign-in, as passkey ceremonies can't be replayed.
	if n, err := s.Redis.Del(ctx, mfaEnrollmentKey(token)).Result(); err != nil || n != 1 {
		return nil, nil, errInvalidEnrollment
	}
	var tokens *Tokens
	var recovery []string
	err = s.inTx(ctx, func(t *txScope) (err error) {
		ctx := t.enter(ctx, app.ProjectID)
		if _, recovery, err = s.finishPasskeyRegistrationTx(ctx, t, meta, user, challengeID, response); err != nil {
			return err
		}
		amr := append(slices.Clone(state.AMR), amrMFA, amrHardwareKey)
		tokens, err = s.startSession(ctx, t, user, app, amr, meta)
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	return tokens, recovery, nil
}

// enforceMFAPolicies ends, at once, the sessions that a policy now
// requires to be two-step verified but aren't (all of a project's, or one
// user's). They sign in again and verify, or enroll. Strict-mode SDKs see
// the revocations within seconds. Runs after the change has committed.
func (s *Service) enforceMFAPolicies(ctx context.Context, meta RequestMeta, actor Actor, user *uuid.UUID) {
	project := mustProject(ctx)
	rows, err := s.q.RevokeSessionsNeedingMFA(ctx, dbgen.RevokeSessionsNeedingMFAParams{ProjectID: project, UserID: user, Now: ptrNow(s.now())})
	if err != nil {
		s.Logger.ErrorContext(ctx, "mfa policy: revoking sessions failed", "err", err)
		return
	}
	if len(rows) == 0 {
		return
	}
	ids := make([]uuid.UUID, len(rows))
	for i, r := range rows {
		ids[i] = r.ID
	}
	s.publishSessionRevocations(ctx, project, ids, ReasonKillSwitch)
	s.audit(ctx, meta, auditEntry{Actor: actor, Action: "mfa.policy_enforced", TargetType: "project", TargetID: project.String(),
		Details: map[string]any{"sessions_revoked": len(ids)}})
}
