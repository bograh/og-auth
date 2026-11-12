package service

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"

	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/og-auth/og-auth/server/internal/accesstoken"
	"github.com/og-auth/og-auth/server/internal/db/dbgen"
	"github.com/og-auth/og-auth/server/internal/secrettoken"
	"github.com/og-auth/og-auth/server/internal/webhook"
)

// Relying-party options and the parts of the OIDC provider beyond the core
// flow (GAP-025): pairwise subject identifiers, RP-initiated and
// back-channel logout, and token introspection for relying parties.

const (
	subjectPublic   = "public"
	subjectPairwise = "pairwise"
)

// OIDCClientOptions are a relying party's protocol options.
type OIDCClientOptions struct {
	// SubjectType is public (sub is the user ID) or pairwise (a stable ID
	// of the user that only this client sees).
	SubjectType string `json:"subject_type"`
	// PostLogoutRedirectURIs are where RP-initiated logout may send the
	// browser afterwards.
	PostLogoutRedirectURIs []string `json:"post_logout_redirect_uris"`
	// BackchannelLogoutURI receives a logout token when one of the
	// client's sessions ends.
	BackchannelLogoutURI *string `json:"backchannel_logout_uri"`
}

func clientOptions(a dbgen.App) OIDCClientOptions {
	return OIDCClientOptions{SubjectType: a.SubjectType, PostLogoutRedirectURIs: a.PostLogoutRedirectUris, BackchannelLogoutURI: a.BackchannelLogoutUri}
}

func (s *Service) oidcClient(ctx context.Context, id uuid.UUID) (dbgen.App, error) {
	app, err := s.q.GetProjectApp(ctx, dbgen.GetProjectAppParams{ID: id, ProjectID: mustProject(ctx)})
	if notFound(err) || (err == nil && app.Type != appTypeOIDC) {
		return app, ErrNotFound
	} else if err != nil {
		return app, fmt.Errorf("service: load app: %w", err)
	}
	return app, nil
}

// AdminGetOIDCClientOptions returns a relying party's options.
func (s *Service) AdminGetOIDCClientOptions(ctx context.Context, id uuid.UUID) (*OIDCClientOptions, error) {
	app, err := s.oidcClient(ctx, id)
	if err != nil {
		return nil, err
	}
	o := clientOptions(app)
	return &o, nil
}

// AdminSetOIDCClientOptions replaces a relying party's options.
func (s *Service) AdminSetOIDCClientOptions(ctx context.Context, meta RequestMeta, actor Actor, id uuid.UUID, in OIDCClientOptions) (*OIDCClientOptions, error) {
	if in.SubjectType == "" {
		in.SubjectType = subjectPublic
	}
	if in.SubjectType != subjectPublic && in.SubjectType != subjectPairwise {
		return nil, validationError(FieldError{Field: "subject_type", Message: "Must be public or pairwise."})
	}
	if len(in.PostLogoutRedirectURIs) > 20 {
		return nil, validationError(FieldError{Field: "post_logout_redirect_uris", Message: "At most 20 entries are allowed."})
	}
	for _, u := range in.PostLogoutRedirectURIs {
		if verr := s.checkURL("post_logout_redirect_uris", u, true); verr != nil {
			return nil, verr
		}
	}
	if in.BackchannelLogoutURI != nil {
		if *in.BackchannelLogoutURI == "" {
			in.BackchannelLogoutURI = nil
		} else if verr := s.checkURL("backchannel_logout_uri", *in.BackchannelLogoutURI, false); verr != nil {
			return nil, verr
		}
	}
	if in.PostLogoutRedirectURIs == nil {
		in.PostLogoutRedirectURIs = []string{}
	}
	defer s.forgetApps()
	app, err := s.q.SetOIDCClientOptions(ctx, dbgen.SetOIDCClientOptionsParams{ID: id, ProjectID: mustProject(ctx), SubjectType: in.SubjectType,
		PostLogoutRedirectUris: in.PostLogoutRedirectURIs, BackchannelLogoutUri: in.BackchannelLogoutURI, Now: s.now()})
	if notFound(err) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, fmt.Errorf("service: save client options: %w", err)
	}
	s.audit(ctx, meta, auditEntry{Actor: actor, Action: "app.oidc_options_updated", TargetType: "app", TargetID: id.String(),
		Details: map[string]any{"subject_type": in.SubjectType}})
	o := clientOptions(app)
	return &o, nil
}

// --- pairwise subjects -----------------------------------------------------

var pairwiseKey struct {
	once sync.Once
	key  []byte
}

// pairwiseSubject is the user's identifier for one client: an HMAC of the
// client and user IDs under a key derived from the master key, shaped as
// a UUID (version 8) so it fits every place a subject goes. Two clients
// can't correlate their users; the same client always sees the same ID.
func (s *Service) pairwiseSubject(client, user uuid.UUID) uuid.UUID {
	pairwiseKey.once.Do(func() {
		master, _ := s.Config.MasterKeyBytes()
		mac := hmac.New(sha256.New, master)
		mac.Write([]byte("og-auth/pairwise-subject/v1"))
		pairwiseKey.key = mac.Sum(nil)
	})
	mac := hmac.New(sha256.New, pairwiseKey.key)
	mac.Write(client[:])
	mac.Write(user[:])
	var id uuid.UUID
	copy(id[:], mac.Sum(nil))
	id[6] = (id[6] & 0x0f) | 0x80 // version 8
	id[8] = (id[8] & 0x3f) | 0x80 // RFC 9562 variant
	return id
}

// subjectFor is the sub a session's tokens carry: pairwise for a relying
// party that asked for it, the user ID otherwise.
func (s *Service) subjectFor(app dbgen.App, session dbgen.Session, user uuid.UUID) uuid.UUID {
	if session.Scopes != nil && app.SubjectType == subjectPairwise {
		return s.pairwiseSubject(app.ID, user)
	}
	return user
}

// subjectMatches checks a token's sub against its session.
func (s *Service) subjectMatches(session dbgen.Session, sub uuid.UUID) bool {
	if sub == session.UserID {
		return true
	}
	return session.Scopes != nil && sub == s.pairwiseSubject(session.AppID, session.UserID)
}

// --- RP-initiated logout ---------------------------------------------------

// EndSessionParams is an OpenID Connect RP-Initiated Logout request.
type EndSessionParams struct {
	IDTokenHint, ClientID, PostLogoutRedirectURI, State string
}

var errBadLogout = newError(http.StatusBadRequest, "invalid_request", "This sign-out link is invalid. Close this page and sign out from the app again.")

// EndSession ends the relying party's session named by the ID token hint
// and returns where to send the browser, or "" to show a signed-out page.
func (s *Service) EndSession(ctx context.Context, meta RequestMeta, p EndSessionParams) (string, error) {
	if err := s.allowIP(ctx, "oauth2:logout", meta, 60); err != nil {
		return "", err
	}
	if p.IDTokenHint == "" || len(p.IDTokenHint) > 8192 || len(p.State) > 1024 {
		return "", errBadLogout
	}
	hint, err := s.Tokens.VerifyIDTokenHint(ctx, p.IDTokenHint)
	if err != nil {
		return "", errBadLogout
	}
	if p.ClientID != "" && p.ClientID != hint.Audience.String() {
		return "", errBadLogout
	}
	client, err := s.q.GetApp(ctx, hint.Audience)
	if err != nil || client.Type != appTypeOIDC {
		return "", errBadLogout
	}
	ctx = WithProject(ctx, client.ProjectID)
	if p.PostLogoutRedirectURI != "" && !slices.Contains(client.PostLogoutRedirectUris, p.PostLogoutRedirectURI) {
		return "", errBadLogout
	}
	session, err := s.q.GetProjectSession(ctx, dbgen.GetProjectSessionParams{ID: hint.SessionID, ProjectID: client.ProjectID})
	if err == nil && session.AppID == client.ID && session.RevokedAt == nil {
		if err := s.inTx(ctx, func(t *txScope) error {
			return s.revokeSessionTx(ctx, t, meta, session.ID, ReasonUserLogout, Actor{Type: "system", ID: "oauth:" + client.ID.String()})
		}); err != nil {
			return "", err
		}
	}
	if p.PostLogoutRedirectURI == "" {
		return "", nil
	}
	return redirectWithParams(p.PostLogoutRedirectURI, map[string]string{"state": p.State}), nil
}

// --- back-channel logout ---------------------------------------------------

const (
	backchannelBatch    = 50
	backchannelAttempts = 5
	// backchannelWindow is how far back revocations are announced.
	backchannelWindow = 24 * time.Hour
)

var (
	logoutClientOnce sync.Once
	logoutClient     *http.Client
)

// RunBackchannelLogouts tells relying parties about their ended sessions
// (OpenID Connect Back-Channel Logout). It covers every way a session
// ends, since it reads revoked sessions rather than hooking each path.
// Each session is announced once; failures are retried on later runs, up
// to backchannelAttempts.
func (s *Service) RunBackchannelLogouts(ctx context.Context) (int, error) {
	logoutClientOnce.Do(func() { logoutClient = webhook.NewClient(s.Config.Security.WebhookAllowPrivate, 5*time.Second) })
	rows, err := s.q.ListPendingBackchannelLogouts(ctx, dbgen.ListPendingBackchannelLogoutsParams{Since: ptrTime(s.now().Add(-backchannelWindow)), Lim: backchannelBatch})
	if err != nil {
		return 0, fmt.Errorf("service: list pending logouts: %w", err)
	}
	sent := 0
	for _, r := range rows {
		pctx := WithProject(ctx, r.ProjectID)
		sub := r.UserID
		if r.SubjectType == subjectPairwise {
			sub = s.pairwiseSubject(r.AppID, r.UserID)
		}
		ok := false
		token, err := s.Tokens.IssueLogoutToken(pctx, accesstoken.LogoutToken{Subject: sub.String(), Audience: r.AppID, SessionID: r.ID, ProjectID: r.ProjectID})
		if err == nil && r.BackchannelLogoutUri != nil {
			ok = postLogoutToken(pctx, *r.BackchannelLogoutUri, token) == nil
		}
		done := ok || r.LogoutAttempts+1 >= backchannelAttempts
		if !ok {
			s.Logger.WarnContext(pctx, "back-channel logout not delivered", slog.String("app_id", r.AppID.String()), slog.Int("attempt", int(r.LogoutAttempts)+1))
		} else {
			sent++
		}
		if err := s.q.MarkBackchannelLogout(pctx, dbgen.MarkBackchannelLogoutParams{ID: r.ID, Done: done, Now: s.now()}); err != nil {
			return sent, fmt.Errorf("service: mark logout: %w", err)
		}
	}
	return sent, nil
}

func postLogoutToken(ctx context.Context, target, token string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, strings.NewReader(url.Values{"logout_token": {token}}.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := logoutClient.Do(req)
	if err != nil {
		return err
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusNoContent {
		return fmt.Errorf("back-channel logout answered %d", res.StatusCode)
	}
	return nil
}

func ptrTime(t time.Time) *time.Time { return &t }

// --- introspection for relying parties -------------------------------------

// RPIntrospection is an RFC 7662 answer to a relying party.
type RPIntrospection struct {
	Active    bool   `json:"active"`
	Scope     string `json:"scope,omitempty"`
	ClientID  string `json:"client_id,omitempty"`
	Subject   string `json:"sub,omitempty"`
	TokenType string `json:"token_type,omitempty"`
	ExpiresAt int64  `json:"exp,omitempty"`
	IssuedAt  int64  `json:"iat,omitempty"`
	Issuer    string `json:"iss,omitempty"`
	Audience  string `json:"aud,omitempty"`
	SessionID string `json:"sid,omitempty"`
}

// IntrospectForClient answers RFC 7662 for an authenticated relying party.
// Only the client's own live tokens are active; anything else, including
// another client's token, is {"active": false}.
func (s *Service) IntrospectForClient(ctx context.Context, clientID, secret, token string) (*RPIntrospection, error) {
	client, err := s.authenticateClient(ctx, clientID, secret)
	if err != nil {
		return nil, err
	}
	if client.ClientSecretHash == nil {
		// Public clients hold no secret, so anyone could ask as them.
		return nil, oauthErr(http.StatusUnauthorized, "invalid_client", "Introspection needs a confidential client.")
	}
	ctx = WithProject(ctx, client.ProjectID)
	inactive := &RPIntrospection{}
	now := s.now()
	var session dbgen.Session
	out := &RPIntrospection{Active: true, ClientID: client.ID.String(), Issuer: s.issuer(ctx), Audience: client.ID.String()}
	if id, hash, ok := secrettoken.ParseRefresh(token); ok {
		rt, err := s.q.GetRefreshToken(ctx, id)
		if err != nil || !secrettoken.Equal(rt.TokenHash, hash) || rt.RotatedAt != nil || !now.Before(rt.ExpiresAt) {
			return inactive, nil //nolint:nilerr // unknown tokens are simply inactive
		}
		if session, err = s.q.GetProjectSession(ctx, dbgen.GetProjectSessionParams{ID: rt.SessionID, ProjectID: client.ProjectID}); err != nil {
			return inactive, nil //nolint:nilerr // as above
		}
		out.TokenType, out.ExpiresAt, out.IssuedAt = "refresh_token", rt.ExpiresAt.Unix(), rt.CreatedAt.Unix()
	} else {
		claims, err := s.Tokens.Verify(ctx, token)
		if err != nil {
			return inactive, nil //nolint:nilerr // as above
		}
		if session, err = s.q.GetProjectSession(ctx, dbgen.GetProjectSessionParams{ID: claims.SessionID, ProjectID: client.ProjectID}); err != nil {
			return inactive, nil //nolint:nilerr // as above
		}
		user, err := s.q.GetUser(ctx, dbgen.GetUserParams{ID: session.UserID, ProjectID: client.ProjectID})
		if err != nil || (user.TokensValidAfter != nil && claims.IssuedAt.Before(*user.TokensValidAfter)) {
			return inactive, nil //nolint:nilerr // as above
		}
		out.TokenType, out.ExpiresAt, out.IssuedAt = "Bearer", claims.ExpiresAt.Unix(), claims.IssuedAt.Unix()
	}
	if session.AppID != client.ID || session.Scopes == nil || !sessionLive(session, now) {
		return inactive, nil
	}
	out.Scope = strings.Join(session.Scopes, " ")
	out.Subject = s.subjectFor(client, session, session.UserID).String()
	out.SessionID = session.ID.String()
	return out, nil
}
