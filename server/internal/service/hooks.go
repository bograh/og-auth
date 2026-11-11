package service

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/og-auth/og-auth/server/internal/db/dbgen"
	"github.com/og-auth/og-auth/server/internal/secrettoken"
	"github.com/og-auth/og-auth/server/internal/webhook"
)

// Synchronous hooks (EVT-5). Og-Auth calls the customer's server and waits
// for the answer:
//
//   - pre_sign_up, before an account is created by sign-up (password, magic
//     link, social, single sign-on, one-time code): allow or refuse, and
//     optionally set public metadata. Accounts that admins create, import or
//     provision through SCIM do not call it.
//   - pre_token, before every access token (sign-in and refresh): extra
//     claims for the token (SES-9).
//
// Requests are signed like webhooks (Og-Auth-Signature). A hook that times
// out, errors or answers nonsense counts as failed; fail_open then decides
// between carrying on without it and refusing.

// The hook kinds.
const (
	HookPreSignUp = "pre_sign_up"
	HookPreToken  = "pre_token"
)

const (
	maxHookResponse   = 16 << 10
	maxCustomClaims   = 4 << 10
	defaultHookTimout = 2000
)

// reservedClaims may not be set by pre_token: they are Og-Auth's.
var reservedClaims = []string{
	"iss", "sub", "aud", "exp", "nbf", "iat", "jti", "sid", "auth_time", "amr", "acr", "azp", "nonce",
	"org_id", "roles", "perms", "act", "pid", "scope", "scp", "cnf", "client_id",
}

var errHookUnavailable = newError(http.StatusServiceUnavailable, "hook_unavailable", "Sign-in is temporarily unavailable. Try again shortly.")

// hookHTTP is the SSRF-safe client for hooks, built once per service from
// its configuration.
func (s *Service) hookHTTP() *http.Client {
	s.hookOnce.Do(func() {
		s.hookClient = webhook.NewClient(s.Config.Security.WebhookAllowPrivate, 6*time.Second)
	})
	return s.hookClient
}

func hookAAD(project uuid.UUID, kind string) []byte {
	return []byte("project_hooks:" + project.String() + ":" + kind)
}

// errHookFailed means the hook did not give a usable answer.
type errHookFailed struct{ reason string }

func (e *errHookFailed) Error() string { return "hook failed: " + e.reason }

// callHook calls the project's hook of kind with payload and decodes the
// answer into out. ran is false when no enabled hook is configured. A failed
// hook returns *errHookFailed and its fail_open setting.
//
// q is the caller's: its transaction's when it has one.
func (s *Service) callHook(ctx context.Context, q *dbgen.Queries, project uuid.UUID, kind string, payload map[string]any, out any) (ran, failOpen bool, err error) {
	hook, err := q.GetProjectHook(ctx, dbgen.GetProjectHookParams{ProjectID: project, Kind: kind})
	if notFound(err) || (err == nil && !hook.Enabled) {
		return false, false, nil
	} else if err != nil {
		return false, false, fmt.Errorf("service: load hook: %w", err)
	}
	secret, err := s.Sealer.Open(ctx, hook.SecretEncrypted, hookAAD(project, kind))
	if err != nil {
		return true, hook.FailOpen, &errHookFailed{"secret cannot be decrypted"}
	}
	id := newID().String()
	payload["type"] = kind
	payload["id"] = id
	body, _ := json.Marshal(payload)
	callCtx, cancel := context.WithTimeout(ctx, time.Duration(hook.TimeoutMs)*time.Millisecond)
	defer cancel()
	start := time.Now()
	status, raw, err := webhook.Call(callCtx, s.hookHTTP(), hook.Url, id, secret, body, s.now(), maxHookResponse)
	if err == nil && (status < 200 || status > 299) {
		err = fmt.Errorf("answered %d", status)
	}
	if err == nil && json.Unmarshal(raw, out) != nil {
		err = fmt.Errorf("answer is not the expected JSON")
	}
	if err != nil {
		// Never log the body: it carries the user's email.
		s.Logger.WarnContext(ctx, "hook failed", "kind", kind, "err", err, "fail_open", hook.FailOpen, "ms", time.Since(start).Milliseconds())
		return true, hook.FailOpen, &errHookFailed{err.Error()}
	}
	return true, hook.FailOpen, nil
}

// signUpDecision is pre_sign_up's answer.
type signUpDecision struct {
	Allow          *bool           `json:"allow"`
	Reason         string          `json:"reason"`
	PublicMetadata json.RawMessage `json:"public_metadata"`
}

// preSignUp asks the pre_sign_up hook about a new account. It returns the
// public metadata to start the account with ("{}" when none) or an *Error
// refusing it. t is the caller's transaction, or nil.
func (s *Service) preSignUp(ctx context.Context, t *txScope, app dbgen.App, method, email string, meta RequestMeta) ([]byte, error) {
	var d signUpDecision
	q := s.q
	if t != nil {
		q = t.q
	}
	ran, failOpen, err := s.callHook(ctx, q, app.ProjectID, HookPreSignUp, map[string]any{
		"app_id": app.ID, "method": method, "email": email, "ip": meta.IP.String(),
	}, &d)
	switch {
	case !ran:
		return []byte("{}"), nil
	case err != nil:
		if _, failed := err.(*errHookFailed); !failed { //nolint:errorlint // own type, never wrapped
			return nil, err
		}
		if failOpen {
			return []byte("{}"), nil
		}
		return nil, errHookUnavailable
	case d.Allow == nil:
		if failOpen {
			return []byte("{}"), nil
		}
		return nil, errHookUnavailable
	case !*d.Allow:
		reason := strings.TrimSpace(d.Reason)
		if reason == "" || len(reason) > 200 {
			reason = "Sign-up isn’t available for this address."
		}
		denied := auditEntry{Actor: anonymous, Action: "user.signup", Result: resultDenied,
			Details: map[string]any{"reason": "pre_sign_up_hook", "method": method, "app_id": app.ID}}
		if t != nil {
			t.onFinish(func(ctx context.Context) { s.audit(ctx, meta, denied) })
		} else {
			s.audit(ctx, meta, denied)
		}
		return nil, newError(http.StatusForbidden, "sign_up_denied", reason)
	}
	md := []byte("{}")
	if len(d.PublicMetadata) > 0 && string(d.PublicMetadata) != "null" {
		var obj map[string]any
		if len(d.PublicMetadata) > maxMetadataBytes || json.Unmarshal(d.PublicMetadata, &obj) != nil {
			s.Logger.WarnContext(ctx, "pre_sign_up hook returned unusable public_metadata; ignored")
		} else {
			md = d.PublicMetadata
		}
	}
	return md, nil
}

// tokenClaims is pre_token's answer.
type tokenClaims struct {
	Claims map[string]any `json:"claims"`
}

// preTokenClaims asks the pre_token hook for extra claims. Reserved claim
// names, and answers over 4 KiB, count as a failed hook.
func (s *Service) preTokenClaims(ctx context.Context, q *dbgen.Queries, user dbgen.User, app dbgen.App, session dbgen.Session, roles, perms []string) (map[string]any, error) {
	var pub map[string]any
	_ = json.Unmarshal(user.PublicMetadata, &pub)
	var ans tokenClaims
	ran, failOpen, err := s.callHook(ctx, q, app.ProjectID, HookPreToken, map[string]any{
		"app_id": app.ID, "session_id": session.ID, "org_id": session.OrgID, "roles": roles, "perms": perms,
		"scopes": session.Scopes,
		"user":   map[string]any{"id": user.ID, "email": user.Email, "email_verified": user.EmailVerifiedAt != nil, "public_metadata": pub},
	}, &ans)
	if !ran {
		return nil, nil
	}
	if err == nil {
		raw, _ := json.Marshal(ans.Claims)
		for k := range ans.Claims {
			if slices.Contains(reservedClaims, k) || k == "" {
				err = &errHookFailed{fmt.Sprintf("claim %q is reserved", truncate(k, 32))}
				break
			}
		}
		if err == nil && len(raw) > maxCustomClaims {
			err = &errHookFailed{"claims exceed 4 KiB"}
		}
		if err != nil {
			s.Logger.WarnContext(ctx, "hook failed", "kind", HookPreToken, "err", err, "fail_open", failOpen)
		}
	}
	if err != nil {
		if _, failed := err.(*errHookFailed); !failed { //nolint:errorlint // own type, never wrapped
			return nil, err
		}
		if failOpen {
			return nil, nil
		}
		return nil, errHookUnavailable
	}
	return ans.Claims, nil
}

// --- Admin -----------------------------------------------------------------

// Hook is a configured hook as the admin API shows it (never the secret).
type Hook = dbgen.ProjectHook

// HookInput configures a hook.
type HookInput struct {
	URL          string
	TimeoutMS    *int32
	FailOpen     *bool
	Enabled      *bool
	RotateSecret bool
}

// AdminListHooks lists the project's hooks.
func (s *Service) AdminListHooks(ctx context.Context) ([]Hook, error) {
	out, err := s.q.ListProjectHooks(ctx, mustProject(ctx))
	if err != nil {
		return nil, fmt.Errorf("service: list hooks: %w", err)
	}
	return out, nil
}

// AdminSetHook creates or updates a hook. A new hook, or RotateSecret, gets
// a fresh signing secret, returned once.
func (s *Service) AdminSetHook(ctx context.Context, meta RequestMeta, actor Actor, kind string, in HookInput) (Hook, string, error) {
	project, err := projectOf(ctx)
	if err != nil {
		return Hook{}, "", err
	}
	if kind != HookPreSignUp && kind != HookPreToken {
		return Hook{}, "", ErrNotFound
	}
	if verr := s.checkHookURL(in.URL); verr != nil {
		return Hook{}, "", verr
	}
	timeout := int32(defaultHookTimout)
	failOpen, enabled := false, true
	current, err := s.q.GetProjectHook(ctx, dbgen.GetProjectHookParams{ProjectID: project, Kind: kind})
	exists := err == nil
	if err != nil && !notFound(err) {
		return Hook{}, "", fmt.Errorf("service: load hook: %w", err)
	}
	if exists {
		timeout, failOpen, enabled = current.TimeoutMs, current.FailOpen, current.Enabled
	}
	if in.TimeoutMS != nil {
		if *in.TimeoutMS < 100 || *in.TimeoutMS > 5000 {
			return Hook{}, "", validationError(FieldError{Field: "timeout_ms", Message: "Must be between 100 and 5000."})
		}
		timeout = *in.TimeoutMS
	}
	if in.FailOpen != nil {
		failOpen = *in.FailOpen
	}
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	var secret string
	sealed := current.SecretEncrypted
	if !exists || in.RotateSecret {
		raw, _ := secrettoken.NewOpaque()
		secret = "whsec_" + raw
		if sealed, err = s.Sealer.Seal(ctx, []byte(secret), hookAAD(project, kind)); err != nil {
			return Hook{}, "", err
		}
	}
	hook, err := s.q.UpsertProjectHook(ctx, dbgen.UpsertProjectHookParams{
		ProjectID: project, Kind: kind, Url: in.URL, SecretEncrypted: sealed, TimeoutMs: timeout,
		FailOpen: failOpen, Enabled: enabled, Now: s.now(),
	})
	if err != nil {
		return Hook{}, "", fmt.Errorf("service: save hook: %w", err)
	}
	s.audit(ctx, meta, auditEntry{Actor: actor, Action: "hook.updated", TargetType: "hook", TargetID: kind,
		Details: map[string]any{"fail_open": failOpen, "enabled": enabled, "secret_rotated": secret != ""}})
	return hook, secret, nil
}

// checkHookURL: https only in production; never internal addresses (the
// client refuses them at dial time as well).
func (s *Service) checkHookURL(raw string) *Error {
	bad := validationError(FieldError{Field: "url", Message: "Enter an https URL for the hook."})
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || len(raw) > 2048 {
		return bad
	}
	if u.Scheme != "https" && (u.Scheme != "http" || s.Config.IsProduction()) {
		return bad
	}
	return nil
}

// AdminDeleteHook removes a hook; sign-ups and tokens then proceed without it.
func (s *Service) AdminDeleteHook(ctx context.Context, meta RequestMeta, actor Actor, kind string) error {
	n, err := s.q.DeleteProjectHook(ctx, dbgen.DeleteProjectHookParams{ProjectID: mustProject(ctx), Kind: kind})
	if err != nil {
		return fmt.Errorf("service: delete hook: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	s.audit(ctx, meta, auditEntry{Actor: actor, Action: "hook.deleted", TargetType: "hook", TargetID: kind})
	return nil
}
