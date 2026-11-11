package service

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strings"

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

func (s *Service) pathIssuerURL(pc *projectConf) string {
	return s.Config.Issuer() + IssuerPrefix + pc.slug
}

func (s *Service) domainIssuerURL(pc *projectConf) string {
	scheme := "https"
	if u, err := url.Parse(s.Config.Issuer()); err == nil && u.Scheme == "http" {
		scheme = "http" // local development
	}
	return scheme + "://" + pc.domain
}

// projectIssuerURL is a project's own issuer: its custom domain if it has
// one, else its path under the deployment.
func (s *Service) projectIssuerURL(pc *projectConf) string {
	if pc.domain != "" {
		return s.domainIssuerURL(pc)
	}
	return s.pathIssuerURL(pc)
}

// IssuerFor implements accesstoken.Issuers: the issuer and key ring a
// project's tokens are signed with.
func (s *Service) IssuerFor(ctx context.Context, project uuid.UUID) (string, uuid.UUID) {
	if pc := s.projectConf(ctx, project); pc != nil && pc.ownIssuer {
		return s.projectIssuerURL(pc), project
	}
	return s.Config.Issuer(), keys.Shared
}

// RingIssuers implements accesstoken.Issuers. A project's ring vouches
// for its path issuer and its custom domain's, and keeps doing so after
// the project goes back to the shared issuer, until its keys leave the
// JWKS, so tokens already issued stay valid.
func (s *Service) RingIssuers(ctx context.Context, ring uuid.UUID) []string {
	if ring == keys.Shared {
		return []string{s.Config.Issuer()}
	}
	pc := s.projectConf(ctx, ring)
	if pc == nil {
		return nil
	}
	out := []string{s.pathIssuerURL(pc)}
	if pc.domain != "" {
		out = append(out, s.domainIssuerURL(pc))
	}
	return out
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

// DomainProject resolves a request's host to the project whose custom
// domain it is.
func (s *Service) DomainProject(ctx context.Context, host string) (uuid.UUID, bool) {
	host = strings.ToLower(host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	confs, err := s.projectConfs(ctx)
	if err != nil {
		return uuid.Nil, false
	}
	for _, pc := range confs {
		if pc.domain != "" && pc.domain == host && pc.ownIssuer {
			return pc.id, true
		}
	}
	return uuid.Nil, false
}

// IssuerOrigin is the scheme and host of ctx's project issuer.
func (s *Service) IssuerOrigin(ctx context.Context) string {
	u, err := url.Parse(s.issuer(ctx))
	if err != nil {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// JWKSRing is the key ring whose public keys the JWKS at ctx's issuer
// publishes.
func (s *Service) JWKSRing(ctx context.Context) uuid.UUID {
	_, ring := s.IssuerFor(ctx, mustProject(ctx))
	return ring
}

// IssuerView describes the current project's issuer.
type IssuerView struct {
	OwnIssuer    bool    `json:"own_issuer"`
	CustomDomain *string `json:"custom_domain"`
	Issuer       string  `json:"issuer"`
	DiscoveryURL string  `json:"discovery_url"`
	JWKSURL      string  `json:"jwks_url"`
}

func (s *Service) issuerView(ctx context.Context, project uuid.UUID) IssuerView {
	iss, ring := s.IssuerFor(ctx, project)
	v := IssuerView{OwnIssuer: ring != keys.Shared, Issuer: iss,
		DiscoveryURL: iss + "/.well-known/openid-configuration", JWKSURL: iss + "/.well-known/jwks.json"}
	if pc := s.projectConf(ctx, project); pc != nil && pc.domain != "" {
		v.CustomDomain = &pc.domain
	}
	return v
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
func (s *Service) AdminSetOwnIssuer(ctx context.Context, meta RequestMeta, actor Actor, own bool, domain *string) (*IssuerView, error) {
	id, err := projectOf(ctx)
	if err != nil {
		return nil, err
	}
	if domain != nil {
		d := strings.ToLower(strings.TrimSpace(*domain))
		switch {
		case d == "":
			domain = nil
		case !own:
			return nil, validationError(FieldError{Field: "custom_domain", Message: "A custom domain needs the project's own issuer."})
		case !hostnameRE.MatchString(d) || slices.Contains(s.projectHosts(ctx, uuid.Nil), d):
			return nil, validationError(FieldError{Field: "custom_domain", Message: "Use a host name such as auth.acme.com, other than this server's."})
		default:
			domain = &d
		}
	}
	if own {
		// Keys first: once the flag is set, tokens are signed with them.
		if err := s.Keys.BootstrapRing(ctx, id); err != nil {
			return nil, fmt.Errorf("service: create project keys: %w", err)
		}
	}
	err = s.inTx(ctx, func(t *txScope) error {
		if _, err := t.q.SetProjectCustomDomain(ctx, dbgen.SetProjectCustomDomainParams{ID: id, CustomDomain: domain, Now: s.now()}); err != nil {
			if isUniqueViolation(err) {
				return validationError(FieldError{Field: "custom_domain", Message: "Another project uses this domain."})
			}
			return err
		}
		_, err := t.q.SetProjectOwnIssuer(ctx, dbgen.SetProjectOwnIssuerParams{ID: id, OwnIssuer: own, Now: s.now()})
		return err
	})
	var verr *Error
	if errors.As(err, &verr) {
		return nil, verr
	} else if err != nil {
		return nil, fmt.Errorf("service: save issuer: %w", err)
	}
	s.invalidateProjects(ctx)
	// The hosted pages follow the project to its domain (or back).
	if err := s.inTx(ctx, func(t *txScope) error { return s.moveHostedPages(ctx, t, id) }); err != nil {
		return nil, fmt.Errorf("service: move hosted pages: %w", err)
	}
	v := s.issuerView(ctx, id)
	s.audit(ctx, meta, auditEntry{Actor: actor, Action: "project.issuer_changed", TargetType: "project", TargetID: id.String(),
		Details: map[string]any{"own_issuer": own, "issuer": v.Issuer, "custom_domain": domain}})
	return &v, nil
}

var hostnameRE = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
