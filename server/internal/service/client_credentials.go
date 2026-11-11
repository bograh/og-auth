package service

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/og-auth/og-auth/server/internal/accesstoken"
	"github.com/og-auth/og-auth/server/internal/db/dbgen"
)

// clientCredentials issues a machine client an access token for itself
// (M2M-2, RFC 6749 §4.4). The client has already authenticated with its
// secret. There is no session and no refresh token: the client asks again
// when the token expires.
func (s *Service) clientCredentials(ctx context.Context, meta RequestMeta, client dbgen.App, scope string) (*TokenResponse, error) {
	if err := s.allow(ctx, "oauth2:client_credentials", client.ID.String(), 600, time.Minute); err != nil {
		return nil, err
	}
	if client.Audience == nil {
		return nil, oauthErr(http.StatusBadRequest, "unauthorized_client", "This machine client has no audience configured.")
	}
	// No scope asked for means every allowed scope (RFC 6749 §3.3).
	granted := client.AllowedScopes
	if requested := strings.Fields(scope); len(requested) > 0 {
		for _, sc := range requested {
			if !slices.Contains(client.AllowedScopes, sc) {
				return nil, oauthErr(http.StatusBadRequest, "invalid_scope", fmt.Sprintf("The scope %q is not allowed for this client.", truncate(sc, 64)))
			}
		}
		granted = slices.Compact(slices.Sorted(slices.Values(requested)))
	}

	now := s.now()
	issuedAt := now
	// After the kill switch (REV-4), SDKs refuse tokens issued before it;
	// a token minted in the same second must carry it as iat.
	if epoch, err := s.q.LatestRevocationEpoch(ctx, client.ProjectID); err == nil && epoch.After(issuedAt) {
		issuedAt = epoch
	} else if err != nil && !notFound(err) {
		return nil, fmt.Errorf("service: load revocation epoch: %w", err)
	}
	expires := now.Add(s.lifetimesFor(ctx, client).access)
	token, err := s.Tokens.IssueMachine(ctx, accesstoken.MachineClaims{
		ClientID: client.ID, Audience: *client.Audience, Scope: strings.Join(granted, " "),
		ProjectID: client.ProjectID, IssuedAt: issuedAt, ExpiresAt: expires,
	})
	if err != nil {
		return nil, err
	}
	s.audit(ctx, meta, auditEntry{Actor: Actor{Type: "app", ID: client.ID.String()}, Action: "oauth.client_credentials",
		TargetType: "app", TargetID: client.ID.String(), Details: map[string]any{"scopes": granted}})
	return &TokenResponse{AccessToken: token, TokenType: "Bearer", ExpiresIn: int(expires.Sub(now).Seconds()), Scope: strings.Join(granted, " ")}, nil
}
