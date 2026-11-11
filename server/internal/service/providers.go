package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"golang.org/x/oauth2"

	"github.com/og-auth/og-auth/server/internal/db/dbgen"
	"github.com/og-auth/og-auth/server/internal/secrettoken"
)

// Social sign-in providers (AUTH-6, AUTH-7). Google, Microsoft, Apple and
// generic providers are OpenID Connect: the ID token is verified (signature,
// issuer, audience, expiry, nonce) and is the only source of identity.
// GitHub is plain OAuth 2.0 with its REST API.

const (
	providerTypeMicrosoft = "microsoft"
	providerTypeApple     = "apple"
	providerTypeOIDC      = "oidc"

	microsoftDefaultBase = "https://login.microsoftonline.com"
	appleDefaultIssuer   = "https://appleid.apple.com"
	// microsoftPersonalTenant holds personal Microsoft accounts, whose
	// addresses Microsoft itself verifies.
	microsoftPersonalTenant = "9188040d-6c67-4c5b-b112-36a304b66dad"
)

// providerSettings are what presets need beyond a client ID and secret.
type providerSettings struct {
	// Tenant is Microsoft's directory: a tenant ID or domain, or common,
	// organizations or consumers.
	Tenant string `json:"tenant,omitempty"`
	// TeamID and KeyID identify the key that signs Apple client secrets.
	TeamID string `json:"team_id,omitempty"`
	KeyID  string `json:"key_id,omitempty"`
}

// providerSpec is a configured, enabled provider ready to use.
type providerSpec struct {
	// Key is the {provider} in URLs and the identity's provider: the type
	// for built-in providers, the slug for generic ones.
	Key  string
	Kind string
	Row  dbgen.OauthProvider
	// Issuer is the expected ID token issuer. For multi-tenant Microsoft it
	// is the discovery URL; tokens carry their tenant's issuer instead.
	Issuer      string
	MultiTenant bool
	MSBase      string
	Settings    providerSettings
}

var defaultScopes = map[string][]string{
	providerTypeGoogle:    {oidc.ScopeOpenID, "email", "profile"},
	providerTypeGitHub:    {"read:user", "user:email"},
	providerTypeMicrosoft: {oidc.ScopeOpenID, "email", "profile"},
	providerTypeApple:     {"name", "email"},
	providerTypeOIDC:      {oidc.ScopeOpenID, "email", "profile"},
}

func (s *Service) providerSpec(ctx context.Context, key string) (providerSpec, error) {
	row, err := s.q.GetOAuthProviderByKey(ctx, dbgen.GetOAuthProviderByKeyParams{ProjectID: mustProject(ctx), Key: key})
	if notFound(err) || (err == nil && !row.Enabled) {
		return providerSpec{}, errProviderNotFound
	} else if err != nil {
		return providerSpec{}, fmt.Errorf("service: load provider: %w", err)
	}
	spec := providerSpec{Key: key, Kind: row.Type, Row: row}
	_ = json.Unmarshal(row.Settings, &spec.Settings)
	switch row.Type {
	case providerTypeGoogle:
		spec.Issuer = s.endpoints(providerTypeGoogle).Issuer
	case providerTypeApple:
		spec.Issuer = s.endpoints(providerTypeApple).Issuer
		if spec.Issuer == "" {
			spec.Issuer = appleDefaultIssuer
		}
	case providerTypeMicrosoft:
		spec.MSBase = s.endpoints(providerTypeMicrosoft).Issuer
		if spec.MSBase == "" {
			spec.MSBase = microsoftDefaultBase
		}
		tenant := spec.Settings.Tenant
		if tenant == "" {
			tenant = "common"
		}
		spec.Issuer = spec.MSBase + "/" + tenant + "/v2.0"
		spec.MultiTenant = tenant == "common" || tenant == "organizations" || tenant == "consumers"
	case providerTypeOIDC:
		if row.Issuer != nil {
			spec.Issuer = *row.Issuer
		}
	}
	return spec, nil
}

// oauthConfig builds the OAuth client for an enabled provider.
func (s *Service) oauthConfig(ctx context.Context, key string) (*oauth2.Config, providerSpec, error) {
	spec, err := s.providerSpec(ctx, key)
	if err != nil {
		return nil, providerSpec{}, err
	}
	secret, err := s.Sealer.Open(ctx, spec.Row.ClientSecretEncrypted, providerAAD(spec.Row.ID))
	if err != nil {
		return nil, providerSpec{}, fmt.Errorf("service: decrypt client secret: %w", err)
	}
	cfg := &oauth2.Config{
		ClientID: spec.Row.ClientID, ClientSecret: string(secret),
		RedirectURL: s.Config.Issuer() + "/v1/oauth/" + key + "/callback",
	}
	clear(secret)
	if spec.Kind == providerTypeGitHub {
		ep := s.endpoints(providerTypeGitHub)
		cfg.Endpoint = oauth2.Endpoint{AuthURL: ep.AuthURL, TokenURL: ep.TokenURL, AuthStyle: oauth2.AuthStyleInParams}
	} else {
		p, err := s.oidcProviderFor(ctx, spec)
		if err != nil {
			s.Logger.ErrorContext(ctx, "OIDC discovery failed", slog.String("provider", key), slog.Any("err", err))
			return nil, providerSpec{}, errOAuthUnavailable
		}
		cfg.Endpoint = p.Endpoint()
		cfg.Endpoint.AuthStyle = oauth2.AuthStyleInParams
	}
	if spec.Kind == providerTypeApple {
		// Apple's "client secret" is a short-lived JWT signed with the
		// team's key, which is what is stored (sealed) as the secret.
		jwtSecret, err := s.appleClientSecret(cfg.ClientSecret, spec)
		if err != nil {
			s.Logger.ErrorContext(ctx, "apple client secret could not be signed", slog.Any("err", err))
			return nil, providerSpec{}, errOAuthUnavailable
		}
		cfg.ClientSecret = jwtSecret
	}
	cfg.Scopes = slices.Clone(defaultScopes[spec.Kind])
	for _, sc := range spec.Row.Scopes {
		if !slices.Contains(cfg.Scopes, sc) {
			cfg.Scopes = append(cfg.Scopes, sc)
		}
	}
	return cfg, spec, nil
}

// oidcProviderFor discovers the provider's endpoints and keys, cached.
func (s *Service) oidcProviderFor(ctx context.Context, spec providerSpec) (*oidc.Provider, error) {
	if spec.MultiTenant {
		// Discovery names a templated issuer ({tenantid}); each token
		// carries its own tenant's, checked in oidcProfile.
		ctx = oidc.InsecureIssuerURLContext(ctx, spec.Issuer)
	}
	return s.oidcProvider(ctx, spec.Issuer)
}

func parseAppleKey(raw string) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(raw))
	if block == nil {
		return nil, errors.New("not PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	ec, ok := k.(*ecdsa.PrivateKey)
	if !ok || ec.Curve.Params().Name != "P-256" {
		return nil, errors.New("not a P-256 key")
	}
	return ec, nil
}

func (s *Service) appleClientSecret(privateKeyPEM string, spec providerSpec) (string, error) {
	key, err := parseAppleKey(privateKeyPEM)
	if err != nil {
		return "", err
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: key, KeyID: spec.Settings.KeyID}}, nil)
	if err != nil {
		return "", err
	}
	now := s.now()
	return jwt.Signed(signer).Claims(jwt.Claims{
		Issuer: spec.Settings.TeamID, Subject: spec.Row.ClientID, Audience: jwt.Audience{spec.Issuer},
		IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(5 * time.Minute)),
	}).Serialize()
}

// claimTrue reads a boolean claim some providers send as a string.
func claimTrue(v any) bool { return v == true || v == "true" || v == "True" || v == float64(1) }

// oidcProfile fully validates the ID token (SEC-10) and reads the profile.
func (s *Service) oidcProfile(ctx context.Context, spec providerSpec, cfg *oauth2.Config, token *oauth2.Token, nonce, appleUser string) (*socialProfile, error) {
	rawID, _ := token.Extra("id_token").(string)
	if rawID == "" {
		return nil, errors.New("no id_token in token response")
	}
	provider, err := s.oidcProviderFor(ctx, spec)
	if err != nil {
		return nil, err
	}
	idToken, err := provider.Verifier(&oidc.Config{ClientID: cfg.ClientID, SkipIssuerCheck: spec.MultiTenant, Now: s.now}).
		Verify(oidc.ClientContext(ctx, oauthHTTP), rawID)
	if err != nil {
		return nil, fmt.Errorf("id_token rejected: %w", err)
	}
	if !secrettoken.Equal([]byte(idToken.Nonce), []byte(nonce)) {
		return nil, errors.New("id_token nonce mismatch")
	}
	var claims struct {
		Email         string `json:"email"`
		EmailVerified any    `json:"email_verified"`
		Name          string `json:"name"`
		GivenName     string `json:"given_name"`
		FamilyName    string `json:"family_name"`
		Picture       string `json:"picture"`
		TenantID      string `json:"tid"`
		DomainOwner   any    `json:"xms_edov"`
	}
	if err := idToken.Claims(&claims); err != nil {
		return nil, fmt.Errorf("id_token claims: %w", err)
	}
	if spec.MultiTenant {
		// The issuer must be the token's own tenant's, so a token from one
		// directory cannot claim to come from another.
		if !tenantRE.MatchString(claims.TenantID) || idToken.Issuer != spec.MSBase+"/"+claims.TenantID+"/v2.0" {
			return nil, fmt.Errorf("id_token issuer %q does not match its tenant", idToken.Issuer)
		}
	}
	verified := claimTrue(claims.EmailVerified)
	if spec.Kind == providerTypeMicrosoft {
		// Entra lets directory admins set any address on an account. Only
		// trust it when Microsoft says the domain's owner verified it
		// (the xms_edov optional claim), or for personal accounts.
		verified = claimTrue(claims.DomainOwner) || claims.TenantID == microsoftPersonalTenant
	}
	if !verified || claims.Email == "" {
		return nil, errUnverifiedEmail
	}
	name := firstNonEmpty(claims.Name, strings.TrimSpace(claims.GivenName+" "+claims.FamilyName))
	if name == "" && spec.Kind == providerTypeApple && appleUser != "" && len(appleUser) < 4096 {
		var u struct {
			Name struct {
				FirstName string `json:"firstName"`
				LastName  string `json:"lastName"`
			} `json:"name"`
		}
		if json.Unmarshal([]byte(appleUser), &u) == nil {
			name = firstNonEmpty(strings.TrimSpace(u.Name.FirstName + " " + u.Name.LastName))
		}
	}
	return &socialProfile{Subject: idToken.Subject, Email: claims.Email, Name: name, AvatarURL: claims.Picture}, nil
}

var tenantRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
