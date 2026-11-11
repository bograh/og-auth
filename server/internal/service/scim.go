package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/og-auth/og-auth/server/internal/db/dbgen"
	"github.com/og-auth/og-auth/server/internal/secrettoken"
)

// SCIM 2.0 provisioning (RFC 7643, RFC 7644). The IdP behind a SAML
// connection pushes users: creates them before their first sign-in,
// renames them, and deactivates them when they leave, which signs them out
// everywhere at once.
//
// A SCIM token belongs to one connection and sees only users whose email
// is in that connection's domains: the same trust boundary as SAML sign-in.
// SCIM user IDs are Og-Auth user IDs.

const scimTokenPrefix = "scim_"

// SCIMError is an RFC 7644 §3.12 error.
type SCIMError struct {
	Status   int
	ScimType string
	Detail   string
}

func (e *SCIMError) Error() string { return e.Detail }

func scimErr(status int, scimType, detail string) *SCIMError {
	return &SCIMError{Status: status, ScimType: scimType, Detail: detail}
}

var (
	errSCIMUnauthorized = scimErr(http.StatusUnauthorized, "", "Invalid SCIM token.")
	errSCIMNotFound     = scimErr(http.StatusNotFound, "", "No such user.")
)

// SCIMUser is a user as SCIM shows it.
type SCIMUser struct {
	ID                                uuid.UUID
	UserName, ExternalID, DisplayName string
	GivenName, FamilyName             string
	Active                            bool
	Created, LastModified             time.Time
}

// SCIMUserInput is a create or replace request.
type SCIMUserInput struct {
	UserName, ExternalID, DisplayName, GivenName, FamilyName string
	Active                                                   *bool
}

// SCIMPatchOp is one PATCH operation (RFC 7644 §3.5.2).
type SCIMPatchOp struct {
	Op    string          `json:"op"`
	Path  string          `json:"path"`
	Value json.RawMessage `json:"value"`
}

// scimProfile is what SCIM knows that the user record does not hold.
type scimProfile struct {
	ExternalID string `json:"externalId,omitempty"`
	GivenName  string `json:"givenName,omitempty"`
	FamilyName string `json:"familyName,omitempty"`
}

// SCIMConn is an authenticated SCIM caller: a connection and its domains.
type SCIMConn struct {
	Conn    dbgen.SamlConnection
	Domains []string
}

func (c *SCIMConn) actor() Actor { return Actor{Type: "system", ID: "scim:" + c.Conn.ID.String()} }

func (c *SCIMConn) provider() string { return "scim:" + c.Conn.ID.String() }

func (c *SCIMConn) owns(email string) bool { return slices.Contains(c.Domains, emailDomain(email)) }

// AuthenticateSCIM checks a SCIM bearer token and scopes ctx to its
// connection's project.
func (s *Service) AuthenticateSCIM(ctx context.Context, meta RequestMeta, bearer string) (context.Context, *SCIMConn, error) {
	if err := s.allowIP(ctx, "scim", meta, 600); err != nil {
		return ctx, nil, err
	}
	if !strings.HasPrefix(bearer, scimTokenPrefix) || len(bearer) > 256 {
		return ctx, nil, errSCIMUnauthorized
	}
	conn, err := s.q.GetSAMLConnectionBySCIMToken(ctx, secrettoken.Hash(bearer))
	if notFound(err) {
		return ctx, nil, errSCIMUnauthorized
	} else if err != nil {
		return ctx, nil, fmt.Errorf("service: load scim connection: %w", err)
	}
	ctx = WithProject(ctx, conn.ProjectID)
	domains, err := s.connectionDomains(ctx, conn)
	if err != nil {
		return ctx, nil, err
	}
	return ctx, &SCIMConn{Conn: conn, Domains: domains}, nil
}

func (s *Service) scimUser(ctx context.Context, c *SCIMConn, u dbgen.User) SCIMUser {
	out := SCIMUser{
		ID: u.ID, UserName: u.Email, Active: u.Status == statusActive || u.Status == statusUnverified,
		Created: u.CreatedAt, LastModified: u.UpdatedAt,
	}
	if u.DisplayName != nil {
		out.DisplayName = *u.DisplayName
	}
	if ids, err := s.q.ListIdentitiesByUser(ctx, u.ID); err == nil {
		for _, id := range ids {
			if id.Provider == c.provider() {
				var p scimProfile
				_ = json.Unmarshal(id.RawProfile, &p)
				out.ExternalID, out.GivenName, out.FamilyName = p.ExternalID, p.GivenName, p.FamilyName
			}
		}
	}
	return out
}

// loadSCIMUser loads a user the connection may manage.
func (s *Service) loadSCIMUser(ctx context.Context, c *SCIMConn, id uuid.UUID) (dbgen.User, error) {
	u, err := s.q.GetUser(ctx, dbgen.GetUserParams{ID: id, ProjectID: c.Conn.ProjectID})
	if err != nil || u.DeletedAt != nil || !c.owns(u.Email) {
		return dbgen.User{}, errSCIMNotFound
	}
	return u, nil
}

// SCIMListUsers lists the connection's users. emailFilter, when set, is the
// value of a `userName eq "..."` filter.
func (s *Service) SCIMListUsers(ctx context.Context, c *SCIMConn, emailFilter string, startIndex, count int) ([]SCIMUser, int, error) {
	var email *string
	if emailFilter != "" {
		e, ok := normalizeEmail(emailFilter)
		if !ok {
			return []SCIMUser{}, 0, nil
		}
		email = &e
	}
	startIndex = min(max(startIndex, 1), 1_000_000)
	count = min(max(count, 0), 200)
	total, err := s.q.CountUsersInDomains(ctx, dbgen.CountUsersInDomainsParams{ProjectID: c.Conn.ProjectID, Domains: c.Domains, Email: email})
	if err != nil {
		return nil, 0, fmt.Errorf("service: count scim users: %w", err)
	}
	rows, err := s.q.ListUsersInDomains(ctx, dbgen.ListUsersInDomainsParams{
		ProjectID: c.Conn.ProjectID, Domains: c.Domains, Email: email, Lim: int32(count), Off: int32(startIndex - 1), // both clamped above
	})
	if err != nil {
		return nil, 0, fmt.Errorf("service: list scim users: %w", err)
	}
	out := make([]SCIMUser, len(rows))
	for i, u := range rows {
		out[i] = s.scimUser(ctx, c, u)
	}
	return out, int(total), nil
}

// SCIMFindUserByExternalID answers `externalId eq "..."`: the user whose
// SCIM identity for this connection has that external ID.
func (s *Service) SCIMFindUserByExternalID(ctx context.Context, c *SCIMConn, externalID string) ([]SCIMUser, error) {
	if externalID == "" || len(externalID) > 256 {
		return []SCIMUser{}, nil
	}
	identity, err := s.q.GetIdentityByProviderSubject(ctx, dbgen.GetIdentityByProviderSubjectParams{
		ProjectID: c.Conn.ProjectID, Provider: c.provider(), ProviderSubject: externalID})
	if notFound(err) {
		return []SCIMUser{}, nil
	} else if err != nil {
		return nil, fmt.Errorf("service: find scim user: %w", err)
	}
	u, err := s.loadSCIMUser(ctx, c, identity.UserID)
	if err != nil {
		return []SCIMUser{}, nil //nolint:nilerr // not this connection's user: no match
	}
	return []SCIMUser{s.scimUser(ctx, c, u)}, nil
}

// SCIMGetUser returns one of the connection's users.
func (s *Service) SCIMGetUser(ctx context.Context, c *SCIMConn, id uuid.UUID) (SCIMUser, error) {
	u, err := s.loadSCIMUser(ctx, c, id)
	if err != nil {
		return SCIMUser{}, err
	}
	return s.scimUser(ctx, c, u), nil
}

func displayName(in SCIMUserInput) string {
	if n := strings.TrimSpace(in.DisplayName); n != "" {
		return truncate(n, 200)
	}
	return truncate(strings.TrimSpace(in.GivenName+" "+in.FamilyName), 200)
}

// saveSCIMProfile records externalId and name parts on the SCIM identity.
func (s *Service) saveSCIMProfile(ctx context.Context, t *txScope, c *SCIMConn, userID uuid.UUID, email string, p scimProfile) error {
	raw, _ := json.Marshal(p)
	if err := t.q.DeleteIdentityByProvider(ctx, dbgen.DeleteIdentityByProviderParams{UserID: userID, Provider: c.provider()}); err != nil {
		return fmt.Errorf("service: replace scim identity: %w", err)
	}
	subject := p.ExternalID
	if subject == "" {
		subject = userID.String()
	}
	if _, err := t.q.CreateIdentity(ctx, dbgen.CreateIdentityParams{ProjectID: c.Conn.ProjectID,
		ID: newID(), UserID: userID, Provider: c.provider(), ProviderSubject: subject, ProviderEmail: &email,
		RawProfile: raw, Now: s.now(),
	}); err != nil {
		return fmt.Errorf("service: store scim identity: %w", err)
	}
	return nil
}

// SCIMCreateUser provisions a user. The address must be in the
// connection's domains; it is verified, since the IdP owns the domain.
func (s *Service) SCIMCreateUser(ctx context.Context, meta RequestMeta, c *SCIMConn, in SCIMUserInput) (SCIMUser, error) {
	email, ok := normalizeEmail(in.UserName)
	if !ok {
		return SCIMUser{}, scimErr(http.StatusBadRequest, "invalidValue", "userName must be an email address.")
	}
	if !c.owns(email) {
		return SCIMUser{}, scimErr(http.StatusBadRequest, "invalidValue", "userName is outside this connection’s domains.")
	}
	var user dbgen.User
	err := s.inTx(ctx, func(t *txScope) error {
		if _, err := t.q.GetLiveUserByEmail(ctx, dbgen.GetLiveUserByEmailParams{ProjectID: c.Conn.ProjectID, Email: email}); err == nil {
			return scimErr(http.StatusConflict, "uniqueness", "A user with this userName already exists.")
		} else if !notFound(err) {
			return fmt.Errorf("service: look up user: %w", err)
		}
		now := s.now()
		status := statusActive
		if in.Active != nil && !*in.Active {
			status = statusDisabled
		}
		var err error
		user, err = t.q.CreateUser(ctx, dbgen.CreateUserParams{ProjectID: c.Conn.ProjectID,
			ID: newID(), Email: email, EmailVerifiedAt: &now, Status: status, DisplayName: strPtr(displayName(in)),
			PublicMetadata: []byte("{}"), PrivateMetadata: []byte("{}"), ServerMetadata: []byte("{}"), Now: now,
		})
		if err != nil {
			return fmt.Errorf("service: create user: %w", err)
		}
		if err := s.saveSCIMProfile(ctx, t, c, user.ID, email, scimProfile{ExternalID: truncate(in.ExternalID, 256),
			GivenName: truncate(in.GivenName, 100), FamilyName: truncate(in.FamilyName, 100)}); err != nil {
			return err
		}
		t.emit(ctx, EventUserCreated, userPayload(user))
		t.onCommit(func(ctx context.Context) {
			s.audit(ctx, meta, auditEntry{Actor: c.actor(), Action: "user.created", TargetType: "user", TargetID: user.ID.String(),
				Details: map[string]any{"method": "scim", "connection_id": c.Conn.ID}})
		})
		return nil
	})
	if isUniqueViolation(err) {
		return SCIMUser{}, scimErr(http.StatusConflict, "uniqueness", "A user with this userName already exists.")
	} else if err != nil {
		return SCIMUser{}, err
	}
	return s.scimUser(ctx, c, user), nil
}

// SCIMReplaceUser implements PUT: every attribute SCIM manages is replaced.
func (s *Service) SCIMReplaceUser(ctx context.Context, meta RequestMeta, c *SCIMConn, id uuid.UUID, in SCIMUserInput) (SCIMUser, error) {
	u, err := s.loadSCIMUser(ctx, c, id)
	if err != nil {
		return SCIMUser{}, err
	}
	return s.applySCIM(ctx, meta, c, u, in, true)
}

// SCIMPatchUser implements PATCH for active, userName, displayName,
// externalId and the name parts. Other attributes (titles, phone numbers)
// are accepted and ignored: refusing them would stop the IdP's whole sync.
func (s *Service) SCIMPatchUser(ctx context.Context, meta RequestMeta, c *SCIMConn, id uuid.UUID, ops []SCIMPatchOp) (SCIMUser, error) {
	u, err := s.loadSCIMUser(ctx, c, id)
	if err != nil {
		return SCIMUser{}, err
	}
	cur := s.scimUser(ctx, c, u)
	in := SCIMUserInput{UserName: cur.UserName, ExternalID: cur.ExternalID, DisplayName: cur.DisplayName,
		GivenName: cur.GivenName, FamilyName: cur.FamilyName}
	active := cur.Active
	set := func(path string, v json.RawMessage) error {
		switch strings.ToLower(path) {
		case "active":
			b, ok := scimBool(v)
			if !ok {
				return scimErr(http.StatusBadRequest, "invalidValue", "active must be a boolean.")
			}
			active = b
		case "username":
			in.UserName = scimString(v)
		case "displayname":
			in.DisplayName = scimString(v)
		case "externalid":
			in.ExternalID = scimString(v)
		case "name.givenname":
			in.GivenName = scimString(v)
		case "name.familyname":
			in.FamilyName = scimString(v)
		}
		return nil
	}
	for _, op := range ops {
		switch strings.ToLower(op.Op) {
		case "replace", "add":
		case "remove":
			continue // nothing SCIM manages here can be removed
		default:
			return SCIMUser{}, scimErr(http.StatusBadRequest, "invalidSyntax", "op must be add, replace or remove.")
		}
		if op.Path != "" {
			if err := set(op.Path, op.Value); err != nil {
				return SCIMUser{}, err
			}
			continue
		}
		// No path: value is an object of attributes (Okta's style).
		var obj map[string]json.RawMessage
		if json.Unmarshal(op.Value, &obj) != nil {
			return SCIMUser{}, scimErr(http.StatusBadRequest, "invalidSyntax", "Without a path, value must be an object.")
		}
		for k, v := range obj {
			if k == "name" {
				var name map[string]json.RawMessage
				if json.Unmarshal(v, &name) == nil {
					for nk, nv := range name {
						if err := set("name."+nk, nv); err != nil {
							return SCIMUser{}, err
						}
					}
				}
				continue
			}
			if err := set(k, v); err != nil {
				return SCIMUser{}, err
			}
		}
	}
	in.Active = &active
	return s.applySCIM(ctx, meta, c, u, in, false)
}

func scimString(v json.RawMessage) string {
	var s string
	if json.Unmarshal(v, &s) == nil {
		return strings.TrimSpace(s)
	}
	return ""
}

// scimBool accepts true/false and, as Entra ID sends, "True"/"False".
func scimBool(v json.RawMessage) (bool, bool) {
	var b bool
	if json.Unmarshal(v, &b) == nil {
		return b, true
	}
	switch strings.ToLower(scimString(v)) {
	case "true":
		return true, true
	case "false":
		return false, true
	}
	return false, false
}

// applySCIM writes in to u through the admin update path, so the usual
// events, audit entries and session revocation (on deactivation) happen.
func (s *Service) applySCIM(ctx context.Context, meta RequestMeta, c *SCIMConn, u dbgen.User, in SCIMUserInput, replace bool) (SCIMUser, error) {
	email, ok := normalizeEmail(in.UserName)
	if !ok || !c.owns(email) {
		return SCIMUser{}, scimErr(http.StatusBadRequest, "invalidValue", "userName must be an email address in this connection’s domains.")
	}
	upd := AdminUserInput{}
	if !equalFold(email, u.Email) {
		upd.Email = &email
		verified := true
		upd.EmailVerified = &verified
	}
	name := displayName(in)
	namePtr := strPtr(name)
	upd.DisplayName = &namePtr
	if in.Active != nil || replace {
		status := statusActive
		if in.Active != nil && !*in.Active {
			status = statusDisabled
		}
		// Activating an unverified user leaves them unverified.
		if status != u.Status && (status != statusActive || u.Status != statusUnverified) {
			upd.Status = &status
		}
	}
	if _, err := s.AdminUpdateUser(ctx, meta, c.actor(), u.ID, upd); err != nil {
		var se *Error
		if errors.As(err, &se) && se.Status == http.StatusUnprocessableEntity {
			for _, f := range se.Fields {
				if f.Field == "email" {
					return SCIMUser{}, scimErr(http.StatusConflict, "uniqueness", "Another user already has this userName.")
				}
			}
			return SCIMUser{}, scimErr(http.StatusBadRequest, "invalidValue", se.Detail)
		}
		return SCIMUser{}, err
	}
	err := s.inTx(ctx, func(t *txScope) error {
		return s.saveSCIMProfile(ctx, t, c, u.ID, email, scimProfile{ExternalID: truncate(in.ExternalID, 256),
			GivenName: truncate(in.GivenName, 100), FamilyName: truncate(in.FamilyName, 100)})
	})
	if err != nil {
		return SCIMUser{}, err
	}
	return s.SCIMGetUser(ctx, c, u.ID)
}

// SCIMDeleteUser deletes the account and signs it out everywhere.
func (s *Service) SCIMDeleteUser(ctx context.Context, meta RequestMeta, c *SCIMConn, id uuid.UUID) error {
	if _, err := s.loadSCIMUser(ctx, c, id); err != nil {
		return err
	}
	return s.AdminDeleteUser(ctx, meta, c.actor(), id, false)
}

// AdminSetSCIMToken issues a connection a new SCIM token (shown once), or
// with enable false turns provisioning off.
func (s *Service) AdminSetSCIMToken(ctx context.Context, meta RequestMeta, actor Actor, connID uuid.UUID, enable bool) (string, error) {
	project, err := projectOf(ctx)
	if err != nil {
		return "", err
	}
	if _, err := s.q.GetSAMLConnection(ctx, dbgen.GetSAMLConnectionParams{ID: connID, ProjectID: project}); notFound(err) {
		return "", ErrNotFound
	} else if err != nil {
		return "", fmt.Errorf("service: load connection: %w", err)
	}
	var token string
	var hash []byte
	if enable {
		raw, _ := secrettoken.NewOpaque()
		token = scimTokenPrefix + raw
		hash = secrettoken.Hash(token)
	}
	if err := s.q.SetSCIMToken(ctx, dbgen.SetSCIMTokenParams{ID: connID, ProjectID: project, ScimTokenHash: hash, Now: s.now()}); err != nil {
		return "", fmt.Errorf("service: set scim token: %w", err)
	}
	action := "sso.scim_token_issued"
	if !enable {
		action = "sso.scim_disabled"
	}
	s.audit(ctx, meta, auditEntry{Actor: actor, Action: action, TargetType: "saml_connection", TargetID: connID.String()})
	return token, nil
}

// SCIMBaseURL is the base URL to give the IdP.
func (s *Service) SCIMBaseURL() string { return s.Config.Issuer() + "/scim/v2" }
