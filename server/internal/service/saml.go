package service

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	saml2 "github.com/russellhaering/gosaml2"
	"github.com/russellhaering/gosaml2/types"
	dsig "github.com/russellhaering/goxmldsig"
	dsigtypes "github.com/russellhaering/goxmldsig/types"

	"github.com/og-auth/og-auth/server/internal/db/dbgen"
	ogmail "github.com/og-auth/og-auth/server/internal/mail"
	"github.com/og-auth/og-auth/server/internal/secrettoken"
)

// SAML 2.0 service provider (AUTH-14). Enterprise customers sign their
// people in through their own identity provider.
//
// Only SP-initiated sign-in is accepted: the app starts it, Og-Auth sends
// the browser to the IdP with an AuthnRequest, and the IdP posts a signed
// response to the connection's ACS URL. The response must answer that very
// request (InResponseTo), so unsolicited and replayed responses are refused.
//
// A connection's IdP is believed only about addresses in the connection's
// domains. A customer's IdP can therefore never sign in as a user outside
// its own company.

const (
	samlStateTTL       = 10 * time.Minute
	samlProviderPrefix = "saml:"
	maxSAMLResponse    = 256 << 10
)

// domainRE matches the database's check on saml_connection_domains.
var domainRE = regexp.MustCompile(`^[a-z0-9.-]+\.[a-z]{2,}$`)

var (
	errSSOUnavailable = newError(http.StatusServiceUnavailable, "sso_unavailable", "Single sign-on is temporarily unavailable. Try again shortly.")
	errNoSSO          = newError(http.StatusNotFound, "sso_not_configured", "Single sign-on isn’t set up for this email domain.")
	errBadSAMLState   = newError(http.StatusBadRequest, "invalid_saml_state", "This sign-in has expired or was already used. Start again from the app.")
)

// SAMLConnection is a connection as the service hands it out.
type SAMLConnection struct {
	dbgen.SamlConnection
	Domains    []string
	GroupRoles []GroupRole
	// DefaultRole is the key of DefaultRoleID, or "".
	DefaultRole string
	// Fingerprints are the SHA-256 fingerprints of IdpCertificates.
	Fingerprints []string
}

// GroupRole maps an IdP group to a role key in the connection's
// organization. The first group a user is in wins.
type GroupRole struct {
	Group string `json:"group"`
	Role  string `json:"role"`
}

func groupRoles(raw []byte) []GroupRole {
	out := []GroupRole{}
	_ = json.Unmarshal(raw, &out)
	return out
}

// SAMLConnectionInput creates or replaces a connection. IDPMetadataXML, when
// set, supplies the entity ID, SSO URL and certificates.
type SAMLConnectionInput struct {
	Name           string
	Domains        []string
	IDPEntityID    string
	IDPSSOURL      string
	IDPCertificate []string // PEM
	IDPMetadataXML string
	EmailAttribute *string
	OrgID          *uuid.UUID
	DefaultRole    *string
	Enabled        *bool
	// Enforce refuses every other sign-in method for the domains.
	Enforce bool
	// GroupsAttribute names the attribute listing the user's groups;
	// GroupRoles maps them to roles in OrgID.
	GroupsAttribute *string
	GroupRoles      []GroupRole
	// IDPInitiatedAppID and IDPInitiatedRedirectURI accept IdP-initiated
	// sign-in into that app; nil refuses unsolicited responses.
	IDPInitiatedAppID       *uuid.UUID
	IDPInitiatedRedirectURI *string
	// SignRequests signs AuthnRequests with the connection's SP key.
	SignRequests bool
	// IDPSLOURL receives logout responses (single logout).
	IDPSLOURL *string
}

func (s *Service) samlEntityID(id uuid.UUID) string {
	return s.Config.Issuer() + "/saml/" + id.String()
}

func (s *Service) samlACS(id uuid.UUID) string { return s.samlEntityID(id) + "/acs" }

// samlSP builds the library's service provider for a connection.
func (s *Service) samlSP(ctx context.Context, c dbgen.SamlConnection) (*saml2.SAMLServiceProvider, error) {
	store := &dsig.MemoryX509CertificateStore{}
	for _, raw := range c.IdpCertificates {
		cert, err := parseCertificate(raw)
		if err != nil {
			return nil, fmt.Errorf("service: connection %s certificate: %w", c.ID, err)
		}
		store.Roots = append(store.Roots, cert)
	}
	keys, err := s.spKeyStore(ctx, c)
	if err != nil {
		return nil, err
	}
	sp := &saml2.SAMLServiceProvider{
		IdentityProviderSSOURL:      c.IdpSsoUrl,
		IdentityProviderSSOBinding:  saml2.BindingHttpRedirect,
		IdentityProviderIssuer:      c.IdpEntityID,
		ServiceProviderIssuer:       s.samlEntityID(c.ID),
		AssertionConsumerServiceURL: s.samlACS(c.ID),
		AudienceURI:                 s.samlEntityID(c.ID),
		IDPCertificateStore:         store,
		NameIdFormat:                saml2.NameIdFormatPersistent,
		AllowMissingAttributes:      true,
		Clock:                       dsig.NewFakeClockAt(s.now()),
		MaximumDecompressedBodySize: maxSAMLResponse,
		ServiceProviderSLOURL:       s.samlSLO(c.ID),
	}
	if c.IdpSloUrl != nil {
		sp.IdentityProviderSLOURL = *c.IdpSloUrl
	}
	if keys != nil {
		// Decrypts encrypted assertions, and signs what we send.
		sp.SPKeyStore = keys // SetSPKeyStore doesn\'t feed decryption in this version
		sp.SPSigningKeyStore = keys
		sp.SignAuthnRequests = c.SignRequests
	}
	return sp, nil
}

func parseCertificate(raw string) (*x509.Certificate, error) {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, "-----BEGIN") {
		// Metadata carries bare base64 DER.
		raw = "-----BEGIN CERTIFICATE-----\n" + raw + "\n-----END CERTIFICATE-----"
	}
	block, _ := pem.Decode([]byte(raw))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("not a PEM certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}

// samlState is a sign-in waiting for the IdP's answer.
type samlState struct {
	ConnectionID uuid.UUID `json:"c"`
	RequestID    string    `json:"r"`
	AppID        uuid.UUID `json:"a"`
	RedirectURI  string    `json:"u"`
	ClientState  string    `json:"s,omitempty"`
}

func samlStateKey(relay string) string { return "saml:state:" + string(secrettoken.Hash(relay)) }

func (st samlState) redirect(params map[string]string) string {
	u, err := url.Parse(st.RedirectURI)
	if err != nil {
		return st.RedirectURI
	}
	q := u.Query()
	for k, v := range params {
		q.Set(k, v)
	}
	if st.ClientState != "" {
		q.Set("state", st.ClientState)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// StartSSO begins a SAML sign-in for appID. The connection is found from the
// email's domain, or given directly. It returns the IdP URL to send the
// browser to.
func (s *Service) StartSSO(ctx context.Context, meta RequestMeta, appID uuid.UUID, email string, connectionID *uuid.UUID, redirectURI, clientState string) (string, error) {
	if err := s.allowIP(ctx, "sso", meta, 30); err != nil {
		return "", err
	}
	if s.Redis == nil {
		return "", errSSOUnavailable
	}
	ctx, app, err := s.enterApp(ctx, appID)
	if err != nil {
		return "", err
	}
	if !cookieMode(app) {
		return "", newError(http.StatusBadRequest, "unsupported_app_type", "Single sign-on is available for browser apps (spa, web) only.")
	}
	if !slices.Contains(app.RedirectUris, redirectURI) {
		return "", errBadRedirect
	}
	var conn dbgen.SamlConnection
	switch {
	case connectionID != nil:
		conn, err = s.q.GetSAMLConnection(ctx, dbgen.GetSAMLConnectionParams{ID: *connectionID, ProjectID: app.ProjectID})
	default:
		addr, ok := normalizeEmail(email)
		if !ok {
			return "", validationError(FieldError{Field: "email", Message: "Enter your work email address."})
		}
		conn, err = s.q.GetSAMLConnectionByDomain(ctx, dbgen.GetSAMLConnectionByDomainParams{ProjectID: app.ProjectID, Domain: emailDomain(addr)})
	}
	if notFound(err) || (err == nil && !conn.Enabled) {
		return "", errNoSSO
	} else if err != nil {
		return "", fmt.Errorf("service: load connection: %w", err)
	}
	sp, err := s.samlSP(ctx, conn)
	if err != nil {
		return "", err
	}
	// HTTP-Redirect binding: the signature, if any, goes in the query
	// string, not the document.
	doc, err := sp.BuildAuthRequestDocumentNoSig()
	if err != nil {
		return "", fmt.Errorf("service: build authn request: %w", err)
	}
	relay, _ := secrettoken.NewOpaque()
	raw, _ := json.Marshal(samlState{
		ConnectionID: conn.ID, RequestID: doc.Root().SelectAttrValue("ID", ""), AppID: app.ID,
		RedirectURI: redirectURI, ClientState: truncate(clientState, 1024),
	})
	if err := s.Redis.Set(ctx, samlStateKey(relay), raw, samlStateTTL).Err(); err != nil {
		return "", errSSOUnavailable
	}
	to, err := sp.BuildAuthURLRedirect(relay, doc)
	if err != nil {
		return "", fmt.Errorf("service: build sso url: %w", err)
	}
	return to, nil
}

func emailDomain(email string) string {
	_, domain, _ := strings.Cut(email, "@")
	return strings.ToLower(domain)
}

// CompleteSSO handles the IdP's POST to the ACS URL. Once the state is known
// to be ours, every outcome is a redirect to the app with og_action or
// og_error, like social sign-in.
func (s *Service) CompleteSSO(ctx context.Context, meta RequestMeta, connectionID uuid.UUID, samlResponse, relayState string) (*OAuthResult, error) {
	if s.Redis == nil {
		return nil, errSSOUnavailable
	}
	if len(relayState) > 1024 || samlResponse == "" || len(samlResponse) > maxSAMLResponse {
		return nil, errBadSAMLState
	}
	var st samlState
	unsolicited := false
	raw, err := s.Redis.GetDel(ctx, samlStateKey(relayState)).Bytes() // single use
	if relayState == "" || err != nil {
		// Not a sign-in we started: an IdP-initiated one, if the connection
		// accepts those.
		conn, err := s.q.GetSAMLConnectionAnyProject(ctx, connectionID)
		if err != nil || conn.IdpInitiatedAppID == nil || conn.IdpInitiatedRedirectUri == nil {
			return nil, errBadSAMLState
		}
		st = samlState{ConnectionID: conn.ID, AppID: *conn.IdpInitiatedAppID, RedirectURI: *conn.IdpInitiatedRedirectUri}
		unsolicited = true
	} else if json.Unmarshal(raw, &st) != nil || st.ConnectionID != connectionID {
		return nil, errBadSAMLState
	}
	ctx, app, err := s.enterApp(ctx, st.AppID)
	if err != nil {
		return nil, errBadSAMLState
	}
	fail := func(code string, cause error) (*OAuthResult, error) {
		attrs := map[string]any{"connection_id": connectionID, "reason": code}
		if cause != nil {
			s.Logger.WarnContext(ctx, "saml sign-in refused", "connection_id", connectionID, "reason", code, "err", cause)
		}
		s.audit(ctx, meta, auditEntry{Actor: anonymous, Action: "signin.sso", Result: resultFailure, Details: attrs})
		return &OAuthResult{RedirectURL: st.redirect(map[string]string{"og_error": code})}, nil
	}
	conn, err := s.q.GetSAMLConnection(ctx, dbgen.GetSAMLConnectionParams{ID: connectionID, ProjectID: app.ProjectID})
	if err != nil || !conn.Enabled {
		return fail("sso_not_configured", err)
	}
	sp, err := s.samlSP(ctx, conn)
	if err != nil {
		return fail("sso_misconfigured", err)
	}
	info, err := sp.RetrieveAssertionInfo(samlResponse)
	if err != nil {
		return fail("sso_invalid_response", err)
	}
	// The library reports time and audience problems as warnings.
	if info.WarningInfo == nil || info.WarningInfo.InvalidTime || info.WarningInfo.NotInAudience {
		return fail("sso_invalid_response", errors.New("assertion expired, not yet valid, or for another audience"))
	}
	// Bound to our request: refuses responses to someone else's sign-in.
	// An IdP-initiated response answers no request, and each one is used
	// once.
	a := info.Assertions[0]
	if a.Subject == nil || a.Subject.SubjectConfirmation == nil || a.Subject.SubjectConfirmation.SubjectConfirmationData == nil ||
		a.Subject.SubjectConfirmation.SubjectConfirmationData.InResponseTo != st.RequestID {
		return fail("sso_invalid_response", errors.New("assertion does not answer this request"))
	}
	if unsolicited {
		notAfter := s.now().Add(5 * time.Minute)
		if a.Conditions != nil {
			if t, err := time.Parse(time.RFC3339, a.Conditions.NotOnOrAfter); err == nil {
				notAfter = t
			}
		}
		if err := s.claimAssertion(ctx, conn.ID, a.ID, notAfter); err != nil {
			return fail("sso_invalid_response", fmt.Errorf("unsolicited assertion: %w", err))
		}
	}
	nameID := strings.TrimSpace(info.NameID)
	if nameID == "" || len(nameID) > 512 {
		return fail("sso_invalid_response", errors.New("missing NameID"))
	}
	rawEmail := nameID
	if conn.EmailAttribute != nil {
		rawEmail = info.Values.Get(*conn.EmailAttribute)
	}
	email, ok := normalizeEmail(rawEmail)
	if !ok {
		return fail("sso_no_email", nil)
	}
	domains, err := s.connectionDomains(ctx, conn)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(domains, emailDomain(email)) {
		return fail("sso_domain_not_allowed", fmt.Errorf("asserted domain %q is not the connection's", emailDomain(email)))
	}
	name := firstNonEmpty(info.Values.Get("name"), info.Values.Get("displayName"),
		strings.TrimSpace(info.Values.Get("givenName")+" "+info.Values.Get("surname")),
		info.Values.Get("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name"))

	var groups []string
	if conn.GroupsAttribute != nil {
		groups = info.Values.GetAll(*conn.GroupsAttribute)
	}
	user, failure, err := s.resolveSAMLUser(ctx, meta, app, conn, nameID, email, name, groups)
	if err != nil {
		return nil, err
	}
	if failure != "" {
		return fail(failure, nil)
	}
	res, err := s.completeSSOFirstFactor(ctx, meta, user, app, []string{amrFederated})
	if err != nil {
		return nil, err
	}
	if res.MFAEnrollment != nil {
		return &OAuthResult{RedirectURL: st.redirect(map[string]string{"og_action": "mfa_enroll", "og_token": res.MFAEnrollment.Token})}, nil
	}
	if res.MFA != nil {
		return &OAuthResult{RedirectURL: st.redirect(map[string]string{"og_action": "mfa", "og_token": res.MFA.Token})}, nil
	}
	return &OAuthResult{RedirectURL: st.redirect(map[string]string{"og_action": "signed_in"}), Tokens: res.Tokens}, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v = strings.TrimSpace(v); v != "" {
			return truncate(v, 200)
		}
	}
	return ""
}

func (s *Service) connectionDomains(ctx context.Context, conn dbgen.SamlConnection) ([]string, error) {
	rows, err := s.q.ListSAMLConnectionDomains(ctx, conn.ProjectID)
	if err != nil {
		return nil, fmt.Errorf("service: list domains: %w", err)
	}
	var out []string
	for _, r := range rows {
		if r.ConnectionID == conn.ID {
			out = append(out, r.Domain)
		}
	}
	return out, nil
}

// resolveSAMLUser finds or creates the user an assertion names.
//
// The IdP is authoritative for its domains, so an existing account with the
// address is linked. If Og-Auth never verified that account's address,
// whoever registered it may not own it: its password is removed before
// linking (account pre-hijacking), as for magic links.
func (s *Service) resolveSAMLUser(ctx context.Context, meta RequestMeta, app dbgen.App, conn dbgen.SamlConnection, nameID, email, name string, groups []string) (dbgen.User, string, error) {
	provider := samlProviderPrefix + conn.ID.String()
	project := conn.ProjectID
	var user dbgen.User
	var failure string
	err := s.inTx(ctx, func(t *txScope) error {
		now := s.now()
		identity, err := t.q.GetIdentityByProviderSubject(ctx, dbgen.GetIdentityByProviderSubjectParams{ProjectID: project, Provider: provider, ProviderSubject: nameID})
		switch {
		case err == nil:
			if user, err = t.q.GetUser(ctx, dbgen.GetUserParams{ID: identity.UserID, ProjectID: project}); err != nil {
				return fmt.Errorf("service: load user: %w", err)
			}
		case notFound(err):
			existing, err := t.q.GetLiveUserByEmail(ctx, dbgen.GetLiveUserByEmailParams{ProjectID: project, Email: email})
			switch {
			case err == nil:
				user = existing
				if existing.EmailVerifiedAt == nil {
					if err := t.q.DeletePasswordCredential(ctx, existing.ID); err != nil {
						return fmt.Errorf("service: remove unverified password: %w", err)
					}
					if user, err = t.q.MarkUserEmailVerified(ctx, dbgen.MarkUserEmailVerifiedParams{ID: existing.ID, Now: &now}); err != nil {
						return fmt.Errorf("service: verify email: %w", err)
					}
				}
			case notFound(err):
				md, err := s.preSignUp(ctx, t, app, "saml", email, meta)
				if err != nil {
					var se *Error
					if errors.As(err, &se) && se.Code == "sign_up_denied" {
						failure = "sign_up_denied"
						return nil
					}
					return err
				}
				user, err = s.createUser(ctx, t.q, dbgen.CreateUserParams{ProjectID: project,
					ID: newID(), Email: email, EmailVerifiedAt: &now, Status: statusActive, DisplayName: strPtr(name),
					PublicMetadata: md, PrivateMetadata: []byte("{}"), ServerMetadata: []byte("{}"), Now: now,
				})
				if err != nil {
					return fmt.Errorf("service: create user: %w", err)
				}
				t.emit(ctx, EventUserCreated, userPayload(user))
				created := user.ID
				t.onCommit(func(ctx context.Context) {
					s.audit(ctx, meta, auditEntry{Actor: userActor(created), Action: "user.created", TargetType: "user",
						TargetID: created.String(), Details: map[string]any{"method": "saml", "connection_id": conn.ID}})
				})
			default:
				return fmt.Errorf("service: look up user: %w", err)
			}
			if _, err := t.q.CreateIdentity(ctx, dbgen.CreateIdentityParams{ProjectID: project,
				ID: newID(), UserID: user.ID, Provider: provider, ProviderSubject: nameID,
				ProviderEmail: &email, RawProfile: []byte("{}"), Now: now,
			}); err != nil {
				return fmt.Errorf("service: create identity: %w", err)
			}
			t.emit(ctx, EventIdentityLinked, map[string]any{"user_id": user.ID, "provider": provider})
			if err := s.Email.EnqueueEmail(ctx, t.tx, user.Email, ogmail.KindIdentityLinked,
				ogmail.Data{AppName: s.appNameFor(ctx, t.q, user.ID), Detail: "Single sign-on through " + conn.Name}); err != nil {
				return err
			}
		default:
			return fmt.Errorf("service: load identity: %w", err)
		}
		if user.Status != statusActive {
			failure = "account_disabled"
			return nil
		}
		// The IdP is the source of truth for the name it sends.
		if name != "" && (user.DisplayName == nil || *user.DisplayName != name) {
			if user, err = t.q.UpdateUser(ctx, dbgen.UpdateUserParams{ProjectID: project, ID: user.ID, Now: now,
				Email: user.Email, Status: user.Status, SetDisplayName: true, DisplayName: &name}); err != nil {
				return fmt.Errorf("service: update name: %w", err)
			}
		}
		if conn.OrgID != nil {
			// Groups pushed over SCIM, when there are any, take precedence
			// over the assertion's: they are kept current between sign-ins.
			hasSCIM, err := t.q.ConnectionHasSCIMGroups(ctx, dbgen.ConnectionHasSCIMGroupsParams{ProjectID: project, ConnectionID: conn.ID})
			if err != nil {
				return fmt.Errorf("service: check scim groups: %w", err)
			}
			if hasSCIM {
				if groups, err = t.q.UserSCIMGroupNames(ctx, dbgen.UserSCIMGroupNamesParams{ProjectID: project, UserID: user.ID, ConnectionID: conn.ID}); err != nil {
					return fmt.Errorf("service: load scim groups: %w", err)
				}
			}
			return s.syncSAMLMembership(ctx, t, conn, user.ID, groups, now)
		}
		return nil
	})
	if isUniqueViolation(err) {
		return dbgen.User{}, "account_exists", nil
	}
	return user, failure, err
}

// ErrSSORequired refuses other sign-in methods for a domain whose
// connection enforces single sign-on.
var ErrSSORequired = newError(http.StatusForbidden, "sso_required",
	"Your organization signs you in with single sign-on. Use “Sign in with SSO”.")

// refuseIfSSOEnforced returns ErrSSORequired when email's domain belongs to
// a connection that enforces SSO. It depends only on the domain, so it
// reveals nothing about which addresses have accounts.
func (s *Service) refuseIfSSOEnforced(ctx context.Context, meta RequestMeta, project uuid.UUID, email string) error {
	enforced, err := s.q.SSOEnforcedForDomain(ctx, dbgen.SSOEnforcedForDomainParams{ProjectID: project, Domain: emailDomain(email)})
	if err != nil {
		return fmt.Errorf("service: check sso enforcement: %w", err)
	}
	if enforced {
		s.audit(ctx, meta, auditEntry{Actor: anonymous, Action: "signin.sso_required", Result: resultDenied,
			Details: map[string]any{"domain": emailDomain(email)}})
		return ErrSSORequired
	}
	return nil
}

// syncSAMLMembership places the user in the connection's organization. With
// group mappings, the role follows the IdP groups on every sign-in: the
// first mapped group the user is in, else the default role, else they leave
// the organization. Without them, the user joins once with the default role
// and later changes made in Og-Auth are kept.
func (s *Service) syncSAMLMembership(ctx context.Context, t *txScope, conn dbgen.SamlConnection, userID uuid.UUID, groups []string, now time.Time) error {
	project, org := conn.ProjectID, *conn.OrgID
	current, err := t.q.GetMembership(ctx, dbgen.GetMembershipParams{ProjectID: project, OrgID: org, UserID: userID})
	member := err == nil
	if err != nil && !notFound(err) {
		return fmt.Errorf("service: load membership: %w", err)
	}
	mapped := conn.GroupsAttribute != nil && len(groupRoles(conn.GroupRoles)) > 0
	if !mapped && member {
		return nil
	}
	want := conn.DefaultRoleID
	if mapped {
		for _, gr := range groupRoles(conn.GroupRoles) {
			if !slices.Contains(groups, gr.Group) {
				continue
			}
			role, err := t.q.GetRoleByKey(ctx, dbgen.GetRoleByKeyParams{ProjectID: project, Key: gr.Role})
			if notFound(err) {
				continue // the role was deleted since; try the next mapping
			} else if err != nil {
				return fmt.Errorf("service: load role: %w", err)
			}
			want = &role.ID
			break
		}
	}
	payload := map[string]any{"org_id": org, "user_id": userID, "via": "sso"}
	switch {
	case want == nil && member:
		if _, err := t.q.DeleteMembership(ctx, dbgen.DeleteMembershipParams{ProjectID: project, OrgID: org, UserID: userID}); err != nil {
			return fmt.Errorf("service: remove sso member: %w", err)
		}
		t.emit(ctx, EventOrgMemberRemoved, payload)
	case want == nil, member && current.RoleID == *want:
	default:
		if _, err := t.q.UpsertMembership(ctx, dbgen.UpsertMembershipParams{ProjectID: project, OrgID: org, UserID: userID, RoleID: *want, Now: now}); err != nil {
			return fmt.Errorf("service: save sso member: %w", err)
		}
		event := EventOrgMemberAdded
		if member {
			event = EventOrgMemberUpdated
		}
		t.emit(ctx, event, payload)
	}
	return nil
}

// SAMLMetadata is the SP metadata XML for a connection, for the IdP admin.
func (s *Service) SAMLMetadata(ctx context.Context, connectionID uuid.UUID) ([]byte, error) {
	conn, err := s.q.GetSAMLConnectionAnyProject(ctx, connectionID)
	if notFound(err) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, fmt.Errorf("service: load connection: %w", err)
	}
	md := types.EntityDescriptor{
		ValidUntil: s.now().Add(7 * 24 * time.Hour),
		EntityID:   s.samlEntityID(conn.ID),
		SPSSODescriptor: &types.SPSSODescriptor{
			AuthnRequestsSigned:        conn.SignRequests,
			WantAssertionsSigned:       true,
			ProtocolSupportEnumeration: saml2.SAMLProtocolNamespace,
			AssertionConsumerServices: []types.IndexedEndpoint{{
				Binding: saml2.BindingHttpPost, Location: s.samlACS(conn.ID), Index: 1,
			}},
			SingleLogoutServices: []types.Endpoint{{Binding: saml2.BindingHttpPost, Location: s.samlSLO(conn.ID)}},
		},
	}
	if conn.SpCertificate != nil {
		// The SP key: the IdP checks our signatures with it, and may encrypt
		// assertions to it.
		if block, _ := pem.Decode([]byte(*conn.SpCertificate)); block != nil {
			cert := base64.StdEncoding.EncodeToString(block.Bytes)
			for _, use := range []string{"signing", "encryption"} {
				md.SPSSODescriptor.KeyDescriptors = append(md.SPSSODescriptor.KeyDescriptors, types.KeyDescriptor{
					Use: use, KeyInfo: dsigtypes.KeyInfo{X509Data: dsigtypes.X509Data{X509Certificates: []dsigtypes.X509Certificate{{Data: cert}}}},
				})
			}
		}
	}
	out, err := xml.MarshalIndent(md, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("service: encode metadata: %w", err)
	}
	return append([]byte(xml.Header), out...), nil
}

// --- Admin -----------------------------------------------------------------

// parseIDPMetadata fills entity ID, SSO URL (HTTP-Redirect) and signing
// certificates from IdP metadata XML.
func parseIDPMetadata(raw string, in *SAMLConnectionInput) *Error {
	var md types.EntityDescriptor
	if len(raw) > 512<<10 || xml.Unmarshal([]byte(raw), &md) != nil || md.IDPSSODescriptor == nil {
		return validationError(FieldError{Field: "idp_metadata_xml", Message: "Not valid IdP metadata (an EntityDescriptor with an IDPSSODescriptor)."})
	}
	in.IDPEntityID = md.EntityID
	for _, sso := range md.IDPSSODescriptor.SingleSignOnServices {
		if sso.Binding == saml2.BindingHttpRedirect {
			in.IDPSSOURL = sso.Location
		}
	}
	in.IDPCertificate = nil
	for _, kd := range md.IDPSSODescriptor.KeyDescriptors {
		if kd.Use == "" || kd.Use == "signing" {
			for _, c := range kd.KeyInfo.X509Data.X509Certificates {
				in.IDPCertificate = append(in.IDPCertificate, c.Data)
			}
		}
	}
	return nil
}

func (s *Service) checkSAMLInput(ctx context.Context, project uuid.UUID, in *SAMLConnectionInput) (*uuid.UUID, error) {
	if in.IDPMetadataXML != "" {
		if verr := parseIDPMetadata(in.IDPMetadataXML, in); verr != nil {
			return nil, verr
		}
	}
	in.Name = strings.TrimSpace(in.Name)
	var fields []FieldError
	if in.Name == "" || len(in.Name) > 100 {
		fields = append(fields, FieldError{Field: "name", Message: "Name must be 1–100 characters."})
	}
	if in.IDPEntityID == "" || len(in.IDPEntityID) > 1024 {
		fields = append(fields, FieldError{Field: "idp_entity_id", Message: "Enter the IdP’s entity ID (issuer)."})
	}
	if u, err := url.Parse(in.IDPSSOURL); err != nil || u.Host == "" || !s.ssoURLSchemeAllowed(u) {
		fields = append(fields, FieldError{Field: "idp_sso_url", Message: "Enter the IdP’s single sign-on URL (https, HTTP-Redirect binding)."})
	}
	if len(in.IDPCertificate) == 0 || len(in.IDPCertificate) > 5 {
		fields = append(fields, FieldError{Field: "idp_certificate", Message: "Add the IdP’s signing certificate (up to 5)."})
	}
	for _, c := range in.IDPCertificate {
		if _, err := parseCertificate(c); err != nil {
			fields = append(fields, FieldError{Field: "idp_certificate", Message: "Each certificate must be a PEM X.509 certificate."})
			break
		}
	}
	seen := map[string]bool{}
	for i, d := range in.Domains {
		d = strings.ToLower(strings.TrimSpace(d))
		in.Domains[i] = d
		if !domainRE.MatchString(d) || seen[d] {
			fields = append(fields, FieldError{Field: "domains", Message: fmt.Sprintf("%q is not a valid, distinct domain.", truncate(d, 64))})
			break
		}
		seen[d] = true
	}
	if len(in.Domains) == 0 || len(in.Domains) > 50 {
		fields = append(fields, FieldError{Field: "domains", Message: "List 1–50 email domains this IdP signs in."})
	}
	if in.DefaultRole != nil && in.OrgID == nil {
		fields = append(fields, FieldError{Field: "org_id", Message: "A default role needs an organization."})
	}
	if in.OrgID != nil && in.DefaultRole == nil && len(in.GroupRoles) == 0 {
		fields = append(fields, FieldError{Field: "default_role", Message: "Set a default role, group mappings, or both."})
	}
	if in.GroupsAttribute != nil && (strings.TrimSpace(*in.GroupsAttribute) == "" || len(*in.GroupsAttribute) > 256) {
		fields = append(fields, FieldError{Field: "groups_attribute", Message: "The groups attribute is 1–256 characters."})
	}
	if len(in.GroupRoles) > 0 && (in.OrgID == nil || in.GroupsAttribute == nil) {
		fields = append(fields, FieldError{Field: "group_roles", Message: "Group mappings need an organization and a groups attribute."})
	}
	if len(in.GroupRoles) > 50 {
		fields = append(fields, FieldError{Field: "group_roles", Message: "At most 50 group mappings."})
	}
	for _, gr := range in.GroupRoles {
		if strings.TrimSpace(gr.Group) == "" || len(gr.Group) > 256 || gr.Role == "" {
			fields = append(fields, FieldError{Field: "group_roles", Message: "Each mapping needs a group (up to 256 characters) and a role."})
			break
		}
	}
	if len(fields) > 0 {
		return nil, validationError(fields...)
	}
	for _, gr := range in.GroupRoles {
		if _, err := s.q.GetRoleByKey(ctx, dbgen.GetRoleByKeyParams{ProjectID: project, Key: gr.Role}); notFound(err) {
			return nil, validationError(FieldError{Field: "group_roles", Message: fmt.Sprintf("No role %q in this project.", truncate(gr.Role, 64))})
		} else if err != nil {
			return nil, fmt.Errorf("service: load role: %w", err)
		}
	}
	if in.OrgID != nil {
		if _, err := s.q.GetOrganization(ctx, dbgen.GetOrganizationParams{ID: *in.OrgID, ProjectID: project}); notFound(err) {
			return nil, validationError(FieldError{Field: "org_id", Message: "No such organization in this project."})
		} else if err != nil {
			return nil, fmt.Errorf("service: load organization: %w", err)
		}
		if in.DefaultRole == nil {
			return nil, nil //nolint:nilnil // group mappings only
		}
		role, err := s.q.GetRoleByKey(ctx, dbgen.GetRoleByKeyParams{ProjectID: project, Key: *in.DefaultRole})
		if notFound(err) {
			return nil, validationError(FieldError{Field: "default_role", Message: "No such role in this project."})
		} else if err != nil {
			return nil, fmt.Errorf("service: load role: %w", err)
		}
		return &role.ID, nil
	}
	return nil, nil //nolint:nilnil // no role is a valid outcome
}

// ssoURLSchemeAllowed: https, or http to localhost outside production.
func (s *Service) ssoURLSchemeAllowed(u *url.URL) bool {
	return u.Scheme == "https" || (u.Scheme == "http" && localHost(u.Hostname()) && !s.Config.IsProduction())
}

func (s *Service) samlConnection(ctx context.Context, c dbgen.SamlConnection) (SAMLConnection, error) {
	domains, err := s.connectionDomains(ctx, c)
	if err != nil {
		return SAMLConnection{}, err
	}
	if domains == nil {
		domains = []string{}
	}
	out := SAMLConnection{SamlConnection: c, Domains: domains, GroupRoles: groupRoles(c.GroupRoles), Fingerprints: []string{}}
	for _, cert := range c.IdpCertificates {
		out.Fingerprints = append(out.Fingerprints, certFingerprint(cert))
	}
	if c.DefaultRoleID != nil {
		if role, err := s.q.GetRole(ctx, dbgen.GetRoleParams{ID: *c.DefaultRoleID, ProjectID: c.ProjectID}); err == nil {
			out.DefaultRole = role.Key
		}
	}
	return out, nil
}

// AdminCreateSAMLConnection adds a connection to the current project.
func (s *Service) AdminCreateSAMLConnection(ctx context.Context, meta RequestMeta, actor Actor, in SAMLConnectionInput) (SAMLConnection, error) {
	return s.saveSAMLConnection(ctx, meta, actor, nil, in)
}

// AdminUpdateSAMLConnection replaces a connection's settings.
func (s *Service) AdminUpdateSAMLConnection(ctx context.Context, meta RequestMeta, actor Actor, id uuid.UUID, in SAMLConnectionInput) (SAMLConnection, error) {
	return s.saveSAMLConnection(ctx, meta, actor, &id, in)
}

func (s *Service) saveSAMLConnection(ctx context.Context, meta RequestMeta, actor Actor, id *uuid.UUID, in SAMLConnectionInput) (SAMLConnection, error) {
	project, err := projectOf(ctx)
	if err != nil {
		return SAMLConnection{}, err
	}
	if id != nil && len(in.IDPCertificate) == 0 && in.IDPMetadataXML == "" {
		// Not sent: keep the certificates the connection has.
		if cur, err := s.q.GetSAMLConnection(ctx, dbgen.GetSAMLConnectionParams{ID: *id, ProjectID: project}); err == nil {
			in.IDPCertificate = cur.IdpCertificates
		}
	}
	if verr := s.checkSAMLOptions(ctx, project, &in); verr != nil {
		return SAMLConnection{}, verr
	}
	roleID, err := s.checkSAMLInput(ctx, project, &in)
	if err != nil {
		return SAMLConnection{}, err
	}
	enabled := in.Enabled == nil || *in.Enabled
	if in.GroupRoles == nil {
		in.GroupRoles = []GroupRole{}
	}
	mappings, _ := json.Marshal(in.GroupRoles)
	var out dbgen.SamlConnection
	err = s.inTx(ctx, func(t *txScope) error {
		now := s.now()
		if id == nil {
			out, err = t.q.CreateSAMLConnection(ctx, dbgen.CreateSAMLConnectionParams{
				ID: newID(), ProjectID: project, Name: in.Name, IdpEntityID: in.IDPEntityID, IdpSsoUrl: in.IDPSSOURL,
				IdpCertificates: in.IDPCertificate, EmailAttribute: in.EmailAttribute, OrgID: in.OrgID, DefaultRoleID: roleID,
				Enabled: enabled, Enforce: in.Enforce, GroupsAttribute: in.GroupsAttribute, GroupRoles: mappings, Now: now,
			})
		} else {
			out, err = t.q.UpdateSAMLConnection(ctx, dbgen.UpdateSAMLConnectionParams{
				ID: *id, ProjectID: project, Name: in.Name, IdpEntityID: in.IDPEntityID, IdpSsoUrl: in.IDPSSOURL,
				IdpCertificates: in.IDPCertificate, EmailAttribute: in.EmailAttribute, OrgID: in.OrgID, DefaultRoleID: roleID,
				Enabled: enabled, Enforce: in.Enforce, GroupsAttribute: in.GroupsAttribute, GroupRoles: mappings, Now: now,
			})
			if notFound(err) {
				return ErrNotFound
			}
		}
		if err != nil {
			return fmt.Errorf("service: save connection: %w", err)
		}
		if err := t.q.ClearSAMLConnectionDomains(ctx, dbgen.ClearSAMLConnectionDomainsParams{ProjectID: project, ConnectionID: out.ID}); err != nil {
			return fmt.Errorf("service: clear domains: %w", err)
		}
		if err := t.q.AddSAMLConnectionDomains(ctx, dbgen.AddSAMLConnectionDomainsParams{ProjectID: project, ConnectionID: out.ID, Domains: in.Domains}); err != nil {
			if isUniqueViolation(err) {
				return validationError(FieldError{Field: "domains", Message: "Another connection already signs in one of these domains."})
			}
			return fmt.Errorf("service: save domains: %w", err)
		}
		if err := t.q.SetSAMLConnectionOptions(ctx, dbgen.SetSAMLConnectionOptionsParams{ID: out.ID, ProjectID: project,
			IdpInitiatedAppID: in.IDPInitiatedAppID, IdpInitiatedRedirectUri: in.IDPInitiatedRedirectURI, SignRequests: in.SignRequests, IdpSloUrl: in.IDPSLOURL}); err != nil {
			return fmt.Errorf("service: save options: %w", err)
		}
		if err := s.ensureSPKey(ctx, t, out); err != nil {
			return err
		}
		out, err = t.q.GetSAMLConnection(ctx, dbgen.GetSAMLConnectionParams{ID: out.ID, ProjectID: project})
		return err
	})
	if err != nil {
		return SAMLConnection{}, err
	}
	action := "sso.connection_created"
	if id != nil {
		action = "sso.connection_updated"
	}
	s.audit(ctx, meta, auditEntry{Actor: actor, Action: action, TargetType: "saml_connection", TargetID: out.ID.String(),
		Details: map[string]any{"domains": in.Domains}})
	return s.samlConnection(ctx, out)
}

// AdminListSAMLConnections lists the project's connections.
func (s *Service) AdminListSAMLConnections(ctx context.Context) ([]SAMLConnection, error) {
	rows, err := s.q.ListSAMLConnections(ctx, mustProject(ctx))
	if err != nil {
		return nil, fmt.Errorf("service: list connections: %w", err)
	}
	out := make([]SAMLConnection, 0, len(rows))
	for _, r := range rows {
		c, err := s.samlConnection(ctx, r)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

// AdminGetSAMLConnection loads one connection.
func (s *Service) AdminGetSAMLConnection(ctx context.Context, id uuid.UUID) (SAMLConnection, error) {
	c, err := s.q.GetSAMLConnection(ctx, dbgen.GetSAMLConnectionParams{ID: id, ProjectID: mustProject(ctx)})
	if notFound(err) {
		return SAMLConnection{}, ErrNotFound
	} else if err != nil {
		return SAMLConnection{}, fmt.Errorf("service: load connection: %w", err)
	}
	return s.samlConnection(ctx, c)
}

// AdminDeleteSAMLConnection removes a connection. Users keep their accounts;
// they sign in another way from now on.
func (s *Service) AdminDeleteSAMLConnection(ctx context.Context, meta RequestMeta, actor Actor, id uuid.UUID) error {
	n, err := s.q.DeleteSAMLConnection(ctx, dbgen.DeleteSAMLConnectionParams{ID: id, ProjectID: mustProject(ctx)})
	if err != nil {
		return fmt.Errorf("service: delete connection: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	s.audit(ctx, meta, auditEntry{Actor: actor, Action: "sso.connection_deleted", TargetType: "saml_connection", TargetID: id.String()})
	return nil
}

// SAMLEndpoints are the URLs the IdP admin needs.
func (s *Service) SAMLEndpoints(id uuid.UUID) (entityID, acs, metadata string) {
	return s.samlEntityID(id), s.samlACS(id), s.samlEntityID(id) + "/metadata"
}
