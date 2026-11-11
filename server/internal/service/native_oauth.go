package service

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/og-auth/og-auth/server/internal/db/dbgen"
	"github.com/og-auth/og-auth/server/internal/secrettoken"
)

// Social sign-in for native apps (AUTH-6, SES-6; RFC 8252). The browser
// round trip ends with a short-lived code sent to the app's redirect URI.
// Another app that intercepts it (a custom scheme is not exclusive) cannot
// use it: redeeming it needs the PKCE verifier only the real app holds.

const nativeCodeTTL = 2 * time.Minute

type nativeGrant struct {
	UserID    uuid.UUID `json:"u"`
	AppID     uuid.UUID `json:"a"`
	Challenge string    `json:"c"`
	AMR       []string  `json:"amr"`
}

var errBadNativeCode = newError(http.StatusBadRequest, "invalid_grant", "This sign-in code is invalid or has expired. Start again.")

func nativeCodeKey(code string) string {
	return "oauth:native:" + hex.EncodeToString(secrettoken.Hash(code))
}

func (s *Service) newNativeCode(ctx context.Context, g nativeGrant) (string, error) {
	code, _ := secrettoken.NewOpaque()
	raw, _ := json.Marshal(g)
	if err := s.Redis.Set(ctx, nativeCodeKey(code), raw, nativeCodeTTL).Err(); err != nil {
		return "", errOAuthUnavailable
	}
	return code, nil
}

// ExchangeNativeCode redeems a native app's sign-in code with its PKCE
// verifier and completes sign-in: tokens, or an MFA step.
func (s *Service) ExchangeNativeCode(ctx context.Context, meta RequestMeta, appID uuid.UUID, code, verifier string) (*SignInResult, error) {
	if err := s.allowIP(ctx, "oauth:token", meta, 30); err != nil {
		return nil, err
	}
	if s.Redis == nil {
		return nil, errOAuthUnavailable
	}
	if code == "" || len(code) > 512 || len(verifier) < 43 || len(verifier) > 128 {
		return nil, errBadNativeCode
	}
	// Single use, whether or not the verifier matches: a wrong guess burns
	// the code rather than leaving it to be guessed again.
	raw, err := s.Redis.GetDel(ctx, nativeCodeKey(code)).Bytes()
	if err != nil {
		return nil, errBadNativeCode
	}
	var g nativeGrant
	if json.Unmarshal(raw, &g) != nil || g.AppID != appID {
		return nil, errBadNativeCode
	}
	sum := sha256.Sum256([]byte(verifier))
	if !secrettoken.Equal([]byte(base64.RawURLEncoding.EncodeToString(sum[:])), []byte(g.Challenge)) {
		s.audit(ctx, meta, auditEntry{Actor: anonymous, Action: "signin.social", Result: resultFailure,
			Details: map[string]any{"reason": "pkce_mismatch", "app_id": appID}})
		return nil, errBadNativeCode
	}
	ctx, app, err := s.enterApp(ctx, appID)
	if err != nil {
		return nil, errBadNativeCode
	}
	user, err := s.q.GetUser(ctx, dbgen.GetUserParams{ID: g.UserID, ProjectID: app.ProjectID})
	if err != nil || user.Status != statusActive {
		return nil, errBadNativeCode
	}
	return s.completeFirstFactor(ctx, meta, user, app, g.AMR)
}
