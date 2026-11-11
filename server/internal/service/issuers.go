package service

import (
	"context"
	"fmt"

	"github.com/google/uuid"

	"github.com/og-auth/og-auth/server/internal/db/dbgen"
	"github.com/og-auth/og-auth/server/internal/keys"
)

// Per-project issuers (GAP-022). By default every project shares the
// deployment's issuer and signing keys; tokens are told apart by aud and
// pid. A project can opt in to its own issuer, {public_url}/p/{slug}, with
// its own key ring and JWKS. The whole API is also served under that
// prefix, so an SDK configured with the project's issuer finds everything
// it needs there.

// IssuerPrefix is the path under which a project with its own issuer is
// served.
const IssuerPrefix = "/p/"

func (s *Service) projectIssuerURL(pc *projectConf) string {
	return s.Config.Issuer() + IssuerPrefix + pc.slug
}

// IssuerFor implements accesstoken.Issuers: the issuer and key ring a
// project's tokens are signed with.
func (s *Service) IssuerFor(ctx context.Context, project uuid.UUID) (string, uuid.UUID) {
	if pc := s.projectConf(ctx, project); pc != nil && pc.ownIssuer {
		return s.projectIssuerURL(pc), project
	}
	return s.Config.Issuer(), keys.Shared
}

// RingIssuer implements accesstoken.Issuers. A project's ring keeps
// vouching for its issuer after the project goes back to the shared one,
// until its keys leave the JWKS, so tokens already issued stay valid.
func (s *Service) RingIssuer(ctx context.Context, ring uuid.UUID) (string, bool) {
	if ring == keys.Shared {
		return s.Config.Issuer(), true
	}
	if pc := s.projectConf(ctx, ring); pc != nil {
		return s.projectIssuerURL(pc), true
	}
	return "", false
}

// issuer is the issuer for ctx's project.
func (s *Service) issuer(ctx context.Context) string {
	iss, _ := s.IssuerFor(ctx, mustProject(ctx))
	return iss
}

// IssuerProject resolves the slug of a /p/{slug} path to a project with
// its own issuer.
func (s *Service) IssuerProject(ctx context.Context, slug string) (uuid.UUID, bool) {
	confs, err := s.projectConfs(ctx)
	if err != nil {
		return uuid.Nil, false
	}
	for _, pc := range confs {
		if pc.slug == slug && pc.ownIssuer {
			return pc.id, true
		}
	}
	return uuid.Nil, false
}

// JWKSRing is the key ring whose public keys the JWKS at ctx's issuer
// publishes.
func (s *Service) JWKSRing(ctx context.Context) uuid.UUID {
	_, ring := s.IssuerFor(ctx, mustProject(ctx))
	return ring
}

// IssuerView describes the current project's issuer.
type IssuerView struct {
	OwnIssuer    bool   `json:"own_issuer"`
	Issuer       string `json:"issuer"`
	DiscoveryURL string `json:"discovery_url"`
	JWKSURL      string `json:"jwks_url"`
}

func (s *Service) issuerView(ctx context.Context, project uuid.UUID) IssuerView {
	iss, ring := s.IssuerFor(ctx, project)
	return IssuerView{OwnIssuer: ring != keys.Shared, Issuer: iss,
		DiscoveryURL: iss + "/.well-known/openid-configuration", JWKSURL: iss + "/.well-known/jwks.json"}
}

// AdminGetIssuer returns the current project's issuer.
func (s *Service) AdminGetIssuer(ctx context.Context) (*IssuerView, error) {
	id, err := projectOf(ctx)
	if err != nil {
		return nil, err
	}
	v := s.issuerView(ctx, id)
	return &v, nil
}

// AdminSetOwnIssuer moves the current project to its own issuer, or back
// to the shared one. Tokens already issued stay valid until they expire;
// new ones carry the new issuer, so resource servers must trust it first.
func (s *Service) AdminSetOwnIssuer(ctx context.Context, meta RequestMeta, actor Actor, own bool) (*IssuerView, error) {
	id, err := projectOf(ctx)
	if err != nil {
		return nil, err
	}
	if own {
		// Keys first: once the flag is set, tokens are signed with them.
		if err := s.Keys.BootstrapRing(ctx, id); err != nil {
			return nil, fmt.Errorf("service: create project keys: %w", err)
		}
	}
	if _, err := s.q.SetProjectOwnIssuer(ctx, dbgen.SetProjectOwnIssuerParams{ID: id, OwnIssuer: own, Now: s.now()}); err != nil {
		return nil, fmt.Errorf("service: save issuer: %w", err)
	}
	s.invalidateProjects(ctx)
	v := s.issuerView(ctx, id)
	s.audit(ctx, meta, auditEntry{Actor: actor, Action: "project.issuer_changed", TargetType: "project", TargetID: id.String(),
		Details: map[string]any{"own_issuer": own, "issuer": v.Issuer}})
	return &v, nil
}
