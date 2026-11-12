package service

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/og-auth/og-auth/server/internal/db/dbgen"
	ogmail "github.com/og-auth/og-auth/server/internal/mail"
	"github.com/og-auth/og-auth/server/internal/secrettoken"
)

const invitationTTL = 7 * 24 * time.Hour

var (
	slugPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	keyPattern  = regexp.MustCompile(`^[a-z0-9_.:-]{1,64}$`)

	errSlugTaken   = newError(http.StatusConflict, "slug_taken", "Another organization already uses this slug.")
	errRoleExists  = newError(http.StatusConflict, "role_exists", "A role with this key already exists.")
	errRoleInUse   = newError(http.StatusConflict, "role_in_use", "This role is assigned to organization members. Change their role first.")
	errUnknownRole = validationError(FieldError{Field: "role", Message: "No role with this key exists."})
	errNotMember   = newError(http.StatusForbidden, "not_a_member", "You are not a member of this organization.")
)

// OrgInput creates or updates an organization. Nil fields are unchanged.
type OrgInput struct {
	Name     *string
	Slug     *string
	Metadata json.RawMessage
	// RequiresMFA makes members use two-step verification (AUTH-11).
	RequiresMFA *bool
}

func validateOrg(in OrgInput) *Error {
	if in.Name != nil && (strings.TrimSpace(*in.Name) == "" || len(*in.Name) > 200) {
		return validationError(FieldError{Field: "name", Message: "Name must be 1–200 characters."})
	}
	if in.Slug != nil && !slugPattern.MatchString(*in.Slug) {
		return validationError(FieldError{Field: "slug", Message: "Use lower-case letters, digits and hyphens, starting with a letter or digit."})
	}
	return checkMetadata("metadata", in.Metadata)
}

func orgPayload(o dbgen.Organization) map[string]any {
	return map[string]any{"org": map[string]any{"id": o.ID, "name": o.Name, "slug": o.Slug}}
}

// AdminCreateOrg creates an organization (USR-10). Without a slug, one is
// made from the name and numbered (acme-2, acme-3, ...) until it is free
// in the project; a slug the caller gives must be free as given.
func (s *Service) AdminCreateOrg(ctx context.Context, meta RequestMeta, actor Actor, in OrgInput) (dbgen.Organization, error) {
	if in.Name == nil {
		return dbgen.Organization{}, validationError(FieldError{Field: "name", Message: "Name is required."})
	}
	if verr := validateOrg(in); verr != nil {
		return dbgen.Organization{}, verr
	}
	name := strings.TrimSpace(*in.Name)
	project := mustProject(ctx)
	var (
		org dbgen.Organization
		err error
	)
	for range slugAttempts {
		err = s.inTx(ctx, func(t *txScope) (err error) {
			slug := ""
			if in.Slug != nil {
				slug = *in.Slug
			} else {
				base := slugify(name, "org")
				if err := t.q.LockSlug(ctx, dbgen.LockSlugParams{Scope: "org:" + project.String(), Base: base}); err != nil {
					return err
				}
				taken, err := t.q.OrgSlugsLike(ctx, dbgen.OrgSlugsLikeParams{ProjectID: project, Base: base})
				if err != nil {
					return err
				}
				slug = freeSlug(base, taken)
			}
			org, err = t.q.CreateOrganization(ctx, dbgen.CreateOrganizationParams{ProjectID: project,
				ID: newID(), Name: name, Slug: slug, Metadata: orEmptyObject(in.Metadata), RequiresMfa: in.RequiresMFA != nil && *in.RequiresMFA, Now: s.now(),
			})
			if err != nil {
				return err
			}
			t.emit(ctx, EventOrgCreated, orgPayload(org))
			return nil
		})
		// A generated slug that someone took meanwhile: look again.
		if !isUniqueViolation(err) || in.Slug != nil {
			break
		}
	}
	if isUniqueViolation(err) {
		return dbgen.Organization{}, errSlugTaken
	} else if err != nil {
		return dbgen.Organization{}, fmt.Errorf("service: create org: %w", err)
	}
	s.audit(ctx, meta, auditEntry{Actor: actor, Action: "org.created", TargetType: "org", TargetID: org.ID.String()})
	return org, nil
}

// AdminGetOrg loads an organization.
func (s *Service) AdminGetOrg(ctx context.Context, id uuid.UUID) (dbgen.Organization, error) {
	org, err := s.q.GetOrganization(ctx, dbgen.GetOrganizationParams{ID: id, ProjectID: mustProject(ctx)})
	if notFound(err) {
		return dbgen.Organization{}, ErrNotFound
	} else if err != nil {
		return dbgen.Organization{}, fmt.Errorf("service: load org: %w", err)
	}
	return org, nil
}

// AdminListOrgs lists organizations, optionally filtered by slug prefix or name.
func (s *Service) AdminListOrgs(ctx context.Context, query string, limit int) ([]dbgen.Organization, error) {
	orgs, err := s.q.ListOrganizations(ctx, dbgen.ListOrganizationsParams{ProjectID: mustProject(ctx), Query: strPtr(strings.TrimSpace(query)), Lim: pageSize(limit)})
	if err != nil {
		return nil, fmt.Errorf("service: list orgs: %w", err)
	}
	return orgs, nil
}

// AdminUpdateOrg changes an organization.
func (s *Service) AdminUpdateOrg(ctx context.Context, meta RequestMeta, actor Actor, id uuid.UUID, in OrgInput) (dbgen.Organization, error) {
	if verr := validateOrg(in); verr != nil {
		return dbgen.Organization{}, verr
	}
	p := dbgen.UpdateOrganizationParams{ProjectID: mustProject(ctx), ID: id, Slug: in.Slug, Metadata: in.Metadata, RequiresMfa: in.RequiresMFA, Now: s.now()}
	if in.Name != nil {
		name := strings.TrimSpace(*in.Name)
		p.Name = &name
	}
	org, err := s.q.UpdateOrganization(ctx, p)
	switch {
	case notFound(err):
		return dbgen.Organization{}, ErrNotFound
	case isUniqueViolation(err):
		return dbgen.Organization{}, errSlugTaken
	case err != nil:
		return dbgen.Organization{}, fmt.Errorf("service: update org: %w", err)
	}
	s.audit(ctx, meta, auditEntry{Actor: actor, Action: "org.updated", TargetType: "org", TargetID: id.String()})
	if in.RequiresMFA != nil && *in.RequiresMFA {
		s.enforceMFAPolicies(ctx, meta, actor, nil)
	}
	return org, nil
}

// AdminDeleteOrg deletes an organization. Sessions acting for it are
// revoked, so no token keeps claiming membership of an organization that
// no longer exists.
func (s *Service) AdminDeleteOrg(ctx context.Context, meta RequestMeta, actor Actor, id uuid.UUID) error {
	return s.inTx(ctx, func(t *txScope) error {
		org, err := t.q.GetOrganization(ctx, dbgen.GetOrganizationParams{ID: id, ProjectID: mustProject(ctx)})
		if notFound(err) {
			return ErrNotFound
		} else if err != nil {
			return fmt.Errorf("service: load org: %w", err)
		}
		if err := s.revokeOrgSessionsTx(ctx, t, meta, id, nil, ReasonAdmin, actor); err != nil {
			return err
		}
		if _, err := t.q.DeleteOrganization(ctx, dbgen.DeleteOrganizationParams{ID: id, ProjectID: mustProject(ctx)}); err != nil {
			return fmt.Errorf("service: delete org: %w", err)
		}
		t.emit(ctx, EventOrgDeleted, orgPayload(org))
		t.onCommit(func(ctx context.Context) {
			s.audit(ctx, meta, auditEntry{Actor: actor, Action: "org.deleted", TargetType: "org", TargetID: id.String()})
		})
		return nil
	})
}

// revokeOrgSessionsTx revokes sessions acting for an organization,
// optionally only one user's (REV-4).
func (s *Service) revokeOrgSessionsTx(ctx context.Context, t *txScope, meta RequestMeta, orgID uuid.UUID, userID *uuid.UUID, reason string, actor Actor) error {
	now := s.now()
	ids, err := t.q.RevokeOrgSessions(ctx, dbgen.RevokeOrgSessionsParams{ProjectID: mustProject(ctx), OrgID: &orgID, UserID: userID, Now: &now, Reason: &reason})
	if err != nil {
		return fmt.Errorf("service: revoke org sessions: %w", err)
	}
	for _, sid := range ids {
		t.emit(ctx, EventSessionRevoked, map[string]any{"session_id": sid, "org_id": orgID, "reason": reason})
	}
	t.onCommit(func(ctx context.Context) {
		for _, sid := range ids {
			s.publishSessionRevoked(ctx, sid, now, reason)
		}
		if len(ids) > 0 {
			s.audit(ctx, meta, auditEntry{Actor: actor, Action: "session.revoked_org", TargetType: "org", TargetID: orgID.String(),
				Details: map[string]any{"count": len(ids), "reason": reason}})
		}
	})
	return nil
}

func (s *Service) roleByKey(ctx context.Context, q *dbgen.Queries, key string) (dbgen.Role, error) {
	role, err := q.GetRoleByKey(ctx, dbgen.GetRoleByKeyParams{Key: key, ProjectID: mustProject(ctx)})
	if notFound(err) {
		return dbgen.Role{}, errUnknownRole
	} else if err != nil {
		return dbgen.Role{}, fmt.Errorf("service: load role: %w", err)
	}
	return role, nil
}

// AdminSetMember adds a user to an organization, or changes their role.
func (s *Service) AdminSetMember(ctx context.Context, meta RequestMeta, actor Actor, orgID, userID uuid.UUID, roleKey string) (dbgen.Membership, error) {
	var m dbgen.Membership
	err := s.inTx(ctx, func(t *txScope) error {
		if _, err := t.q.GetOrganization(ctx, dbgen.GetOrganizationParams{ID: orgID, ProjectID: mustProject(ctx)}); notFound(err) {
			return ErrNotFound
		} else if err != nil {
			return fmt.Errorf("service: load org: %w", err)
		}
		if u, err := t.q.GetUser(ctx, dbgen.GetUserParams{ID: userID, ProjectID: mustProject(ctx)}); notFound(err) || (err == nil && u.DeletedAt != nil) {
			return validationError(FieldError{Field: "user_id", Message: "No such user."})
		} else if err != nil {
			return fmt.Errorf("service: load user: %w", err)
		}
		role, err := s.roleByKey(ctx, t.q, roleKey)
		if err != nil {
			return err
		}
		_, existed := t.q.GetMembership(ctx, dbgen.GetMembershipParams{ProjectID: mustProject(ctx), OrgID: orgID, UserID: userID})
		if m, err = t.q.UpsertMembership(ctx, dbgen.UpsertMembershipParams{ProjectID: mustProject(ctx), OrgID: orgID, UserID: userID, RoleID: role.ID, Now: s.now()}); err != nil {
			return fmt.Errorf("service: set membership: %w", err)
		}
		event := EventOrgMemberAdded
		if existed == nil {
			event = EventOrgMemberUpdated
		}
		t.emit(ctx, event, map[string]any{"org_id": orgID, "user_id": userID, "role": roleKey})
		t.onCommit(func(ctx context.Context) {
			s.audit(ctx, meta, auditEntry{Actor: actor, Action: "org.member_set", TargetType: "org", TargetID: orgID.String(),
				Details: map[string]any{"user_id": userID, "role": roleKey}})
		})
		return nil
	})
	if err == nil {
		s.enforceMFAPolicies(ctx, meta, actor, &userID)
	}
	return m, err
}

// AdminRemoveMember removes a user from an organization and ends their
// sessions acting for it.
func (s *Service) AdminRemoveMember(ctx context.Context, meta RequestMeta, actor Actor, orgID, userID uuid.UUID) error {
	return s.inTx(ctx, func(t *txScope) error {
		n, err := t.q.DeleteMembership(ctx, dbgen.DeleteMembershipParams{ProjectID: mustProject(ctx), OrgID: orgID, UserID: userID})
		if err != nil {
			return fmt.Errorf("service: delete membership: %w", err)
		}
		if n == 0 {
			return ErrNotFound
		}
		t.emit(ctx, EventOrgMemberRemoved, map[string]any{"org_id": orgID, "user_id": userID})
		if err := s.revokeOrgSessionsTx(ctx, t, meta, orgID, &userID, ReasonPolicy, actor); err != nil {
			return err
		}
		t.onCommit(func(ctx context.Context) {
			s.audit(ctx, meta, auditEntry{Actor: actor, Action: "org.member_removed", TargetType: "org", TargetID: orgID.String(),
				Details: map[string]any{"user_id": userID}})
		})
		return nil
	})
}

// AdminListMembers lists an organization's members.
func (s *Service) AdminListMembers(ctx context.Context, orgID uuid.UUID) ([]dbgen.ListOrgMembersRow, error) {
	if _, err := s.AdminGetOrg(ctx, orgID); err != nil {
		return nil, err
	}
	rows, err := s.q.ListOrgMembers(ctx, dbgen.ListOrgMembersParams{OrgID: orgID, ProjectID: mustProject(ctx)})
	if err != nil {
		return nil, fmt.Errorf("service: list members: %w", err)
	}
	return rows, nil
}

// AdminInvite emails an invitation to join an organization. appID decides
// which app the link opens.
func (s *Service) AdminInvite(ctx context.Context, meta RequestMeta, actor Actor, orgID, appID uuid.UUID, rawEmail, roleKey string) (dbgen.OrgInvitation, error) {
	email, ok := normalizeEmail(rawEmail)
	if !ok {
		return dbgen.OrgInvitation{}, validationError(FieldError{Field: "email", Message: "Enter a valid email address."})
	}
	ctx, app, err := s.enterApp(ctx, appID)
	if err != nil {
		return dbgen.OrgInvitation{}, err
	}
	var inv dbgen.OrgInvitation
	err = s.inTx(ctx, func(t *txScope) error {
		org, err := t.q.GetOrganization(ctx, dbgen.GetOrganizationParams{ID: orgID, ProjectID: mustProject(ctx)})
		if notFound(err) {
			return ErrNotFound
		} else if err != nil {
			return fmt.Errorf("service: load org: %w", err)
		}
		role, err := s.roleByKey(ctx, t.q, roleKey)
		if err != nil {
			return err
		}
		token, hash := secrettoken.NewOpaque()
		now := s.now()
		inv, err = t.q.CreateInvitation(ctx, dbgen.CreateInvitationParams{ProjectID: mustProject(ctx),
			ID: newID(), OrgID: orgID, Email: email, RoleID: role.ID, TokenHash: hash, InvitedBy: strPtr(actor.ID),
			ExpiresAt: now.Add(invitationTTL), Now: now,
		})
		if err != nil {
			return fmt.Errorf("service: create invitation: %w", err)
		}
		data := actionLink(app, "accept_invitation", token)
		data.Detail, data.ExpiresIn = org.Name, "7 days"
		t.onCommit(func(ctx context.Context) {
			s.audit(ctx, meta, auditEntry{Actor: actor, Action: "org.invited", TargetType: "org", TargetID: orgID.String(),
				Details: map[string]any{"role": roleKey}})
		})
		return s.Email.EnqueueEmail(ctx, t.tx, email, ogmail.KindOrgInvitation, data)
	})
	return inv, err
}

// AdminListInvitations lists an organization's pending invitations.
func (s *Service) AdminListInvitations(ctx context.Context, orgID uuid.UUID) ([]dbgen.ListOrgInvitationsRow, error) {
	rows, err := s.q.ListOrgInvitations(ctx, dbgen.ListOrgInvitationsParams{ProjectID: mustProject(ctx), OrgID: orgID, Now: s.now()})
	if err != nil {
		return nil, fmt.Errorf("service: list invitations: %w", err)
	}
	return rows, nil
}

// AdminRevokeInvitation cancels a pending invitation.
func (s *Service) AdminRevokeInvitation(ctx context.Context, meta RequestMeta, actor Actor, orgID, invitationID uuid.UUID) error {
	n, err := s.q.DeleteInvitation(ctx, dbgen.DeleteInvitationParams{ProjectID: mustProject(ctx), ID: invitationID, OrgID: orgID})
	if err != nil {
		return fmt.Errorf("service: delete invitation: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	s.audit(ctx, meta, auditEntry{Actor: actor, Action: "org.invitation_revoked", TargetType: "org", TargetID: orgID.String()})
	return nil
}

// AcceptInvitation makes the signed-in user a member. The invitation is
// bound to an address, so it only works for the account that owns that
// verified address: a forwarded link cannot be used by someone else.
func (s *Service) AcceptInvitation(ctx context.Context, meta RequestMeta, p *Principal, raw string) (dbgen.Organization, error) {
	if raw == "" || len(raw) > 512 {
		return dbgen.Organization{}, ErrInvalidToken
	}
	var org dbgen.Organization
	err := s.inTx(ctx, func(t *txScope) error {
		inv, err := t.q.GetInvitationByHashForUpdate(ctx, secrettoken.Hash(raw))
		if notFound(err) {
			return ErrInvalidToken
		} else if err != nil {
			return fmt.Errorf("service: load invitation: %w", err)
		}
		// An invitation only admits users of its own project.
		if inv.AcceptedAt != nil || !s.now().Before(inv.ExpiresAt) || inv.ProjectID != p.Session.ProjectID {
			return ErrInvalidToken
		}
		if p.User.EmailVerifiedAt == nil || !sameEmail(inv.Email, p.User.Email) {
			return newError(http.StatusForbidden, "invitation_email_mismatch", "This invitation was sent to a different email address. Sign in with that address to accept it.")
		}
		if org, err = t.q.GetOrganization(ctx, dbgen.GetOrganizationParams{ID: inv.OrgID, ProjectID: mustProject(ctx)}); err != nil {
			return ErrInvalidToken
		}
		if _, err := t.q.UpsertMembership(ctx, dbgen.UpsertMembershipParams{ProjectID: mustProject(ctx), OrgID: inv.OrgID, UserID: p.User.ID, RoleID: inv.RoleID, Now: s.now()}); err != nil {
			return fmt.Errorf("service: add member: %w", err)
		}
		now := s.now()
		if err := t.q.AcceptInvitation(ctx, dbgen.AcceptInvitationParams{ID: inv.ID, Now: &now}); err != nil {
			return fmt.Errorf("service: accept invitation: %w", err)
		}
		t.emit(ctx, EventOrgMemberAdded, map[string]any{"org_id": inv.OrgID, "user_id": p.User.ID, "via": "invitation"})
		t.onCommit(func(ctx context.Context) {
			s.audit(ctx, meta, auditEntry{Actor: userActor(p.User.ID), Action: "org.invitation_accepted", TargetType: "org", TargetID: inv.OrgID.String()})
		})
		return nil
	})
	return org, err
}

// MyOrganization is an organization the user belongs to, with their role.
type MyOrganization struct {
	Org  dbgen.Organization
	Role string
}

// ListMyOrganizations lists the caller's organizations.
func (s *Service) ListMyOrganizations(ctx context.Context, userID uuid.UUID) ([]MyOrganization, error) {
	rows, err := s.q.ListUserOrganizations(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("service: list organizations: %w", err)
	}
	out := make([]MyOrganization, len(rows))
	for i, r := range rows {
		out[i] = MyOrganization{Org: dbgen.Organization{ID: r.ID, Name: r.Name, Slug: r.Slug, Metadata: r.Metadata, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt}, Role: r.RoleKey}
	}
	return out, nil
}

// SwitchOrganization sets (or clears, with nil) the session's active
// organization and returns an access token reflecting it. The refresh
// token is unchanged.
func (s *Service) SwitchOrganization(ctx context.Context, _ RequestMeta, p *Principal, orgID *uuid.UUID) (*Tokens, error) {
	var tokens *Tokens
	err := s.inTx(ctx, func(t *txScope) error {
		if orgID != nil {
			if _, err := t.q.GetMembership(ctx, dbgen.GetMembershipParams{ProjectID: mustProject(ctx), OrgID: *orgID, UserID: p.User.ID}); notFound(err) {
				return errNotMember
			} else if err != nil {
				return fmt.Errorf("service: load membership: %w", err)
			}
		}
		session, err := t.q.SetSessionOrg(ctx, dbgen.SetSessionOrgParams{ID: p.Session.ID, OrgID: orgID})
		if err != nil {
			return fmt.Errorf("service: switch org: %w", err)
		}
		app, err := t.q.GetApp(ctx, session.AppID)
		if err != nil {
			return fmt.Errorf("service: load app: %w", err)
		}
		access, expiresIn, err := s.signAccess(ctx, t, p.User, app, session)
		if err != nil {
			return err
		}
		tokens = &Tokens{AccessToken: access, ExpiresIn: expiresIn, SessionID: session.ID}
		return nil
	})
	return tokens, err
}

// RoleWithPermissions is a role and the permissions it grants.
type RoleWithPermissions struct {
	Role        dbgen.Role
	Permissions []string
}

// RoleInput creates or updates a role. Nil fields are unchanged.
type RoleInput struct {
	Key         *string
	Name        *string
	Description *string
	Permissions []string
	// RequiresMFA makes holders of the role use two-step verification.
	RequiresMFA *bool
	// SetPermissions distinguishes "no change" from "remove all".
	SetPermissions bool
}

func validateRole(in RoleInput) *Error {
	if in.Key != nil && !keyPattern.MatchString(*in.Key) {
		return validationError(FieldError{Field: "key", Message: "Use 1–64 lower-case letters, digits and . _ : -"})
	}
	if in.Name != nil && (strings.TrimSpace(*in.Name) == "" || len(*in.Name) > 100) {
		return validationError(FieldError{Field: "name", Message: "Name must be 1–100 characters."})
	}
	for _, p := range in.Permissions {
		if !keyPattern.MatchString(p) {
			return validationError(FieldError{Field: "permissions", Message: fmt.Sprintf("%q is not a valid permission key.", truncate(p, 64))})
		}
	}
	return nil
}

// setRolePermissions replaces a role's permissions, creating any
// permission keys that do not exist yet.
func (s *Service) setRolePermissions(ctx context.Context, q *dbgen.Queries, roleID uuid.UUID, perms []string) error {
	for _, p := range perms {
		if err := q.CreatePermission(ctx, dbgen.CreatePermissionParams{ProjectID: mustProject(ctx), Key: p, Description: ""}); err != nil {
			return fmt.Errorf("service: create permission: %w", err)
		}
	}
	slices.Sort(perms)
	if err := q.SetRolePermissions(ctx, dbgen.SetRolePermissionsParams{ProjectID: mustProject(ctx), RoleID: roleID, Permissions: slices.Compact(perms)}); err != nil {
		return fmt.Errorf("service: set role permissions: %w", err)
	}
	return nil
}

// AdminCreateRole defines a role (USR-11).
func (s *Service) AdminCreateRole(ctx context.Context, meta RequestMeta, actor Actor, in RoleInput) (RoleWithPermissions, error) {
	if in.Key == nil || in.Name == nil {
		return RoleWithPermissions{}, validationError(FieldError{Field: "key", Message: "Key and name are required."})
	}
	if verr := validateRole(in); verr != nil {
		return RoleWithPermissions{}, verr
	}
	var out RoleWithPermissions
	err := s.inTx(ctx, func(t *txScope) error {
		description := ""
		if in.Description != nil {
			description = *in.Description
		}
		role, err := t.q.CreateRole(ctx, dbgen.CreateRoleParams{ProjectID: mustProject(ctx), ID: newID(), Key: *in.Key, Name: strings.TrimSpace(*in.Name), Description: description, RequiresMfa: in.RequiresMFA != nil && *in.RequiresMFA, Now: s.now()})
		if err != nil {
			return err
		}
		if err := s.setRolePermissions(ctx, t.q, role.ID, in.Permissions); err != nil {
			return err
		}
		out = RoleWithPermissions{Role: role, Permissions: emptyIfNil(slices.Compact(slices.Sorted(slices.Values(in.Permissions))))}
		return nil
	})
	if isUniqueViolation(err) {
		return RoleWithPermissions{}, errRoleExists
	} else if err != nil {
		return RoleWithPermissions{}, fmt.Errorf("service: create role: %w", err)
	}
	s.audit(ctx, meta, auditEntry{Actor: actor, Action: "role.created", TargetType: "role", TargetID: out.Role.ID.String()})
	return out, nil
}

// AdminListRoles lists roles with their permissions.
func (s *Service) AdminListRoles(ctx context.Context) ([]RoleWithPermissions, error) {
	roles, err := s.q.ListRoles(ctx, mustProject(ctx))
	if err != nil {
		return nil, fmt.Errorf("service: list roles: %w", err)
	}
	grants, err := s.q.ListRolePermissions(ctx, mustProject(ctx))
	if err != nil {
		return nil, fmt.Errorf("service: list role permissions: %w", err)
	}
	byRole := map[uuid.UUID][]string{}
	for _, g := range grants {
		byRole[g.RoleID] = append(byRole[g.RoleID], g.Permission)
	}
	out := make([]RoleWithPermissions, len(roles))
	for i, r := range roles {
		out[i] = RoleWithPermissions{Role: r, Permissions: emptyIfNil(byRole[r.ID])}
	}
	return out, nil
}

// AdminUpdateRole changes a role. Token claims follow at the next refresh.
func (s *Service) AdminUpdateRole(ctx context.Context, meta RequestMeta, actor Actor, id uuid.UUID, in RoleInput) error {
	in.Key = nil // keys are immutable: they are what apps check for
	if verr := validateRole(in); verr != nil {
		return verr
	}
	err := s.inTx(ctx, func(t *txScope) error {
		if _, err := t.q.UpdateRole(ctx, dbgen.UpdateRoleParams{ProjectID: mustProject(ctx), ID: id, Name: in.Name, Description: in.Description, RequiresMfa: in.RequiresMFA, Now: s.now()}); notFound(err) {
			return ErrNotFound
		} else if err != nil {
			return fmt.Errorf("service: update role: %w", err)
		}
		if in.SetPermissions {
			return s.setRolePermissions(ctx, t.q, id, in.Permissions)
		}
		return nil
	})
	if err == nil {
		s.audit(ctx, meta, auditEntry{Actor: actor, Action: "role.updated", TargetType: "role", TargetID: id.String()})
		if in.RequiresMFA != nil && *in.RequiresMFA {
			s.enforceMFAPolicies(ctx, meta, actor, nil)
		}
	}
	return err
}

// AdminDeleteRole deletes a role that no organization member holds.
func (s *Service) AdminDeleteRole(ctx context.Context, meta RequestMeta, actor Actor, id uuid.UUID) error {
	n, err := s.q.DeleteRole(ctx, dbgen.DeleteRoleParams{ID: id, ProjectID: mustProject(ctx)})
	if err != nil {
		if isForeignKeyViolation(err) {
			return errRoleInUse
		}
		return fmt.Errorf("service: delete role: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	s.audit(ctx, meta, auditEntry{Actor: actor, Action: "role.deleted", TargetType: "role", TargetID: id.String()})
	return nil
}

// AdminListUserRoles lists a user's global roles.
func (s *Service) AdminListUserRoles(ctx context.Context, userID uuid.UUID) ([]dbgen.Role, error) {
	roles, err := s.q.ListUserGlobalRoles(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("service: list user roles: %w", err)
	}
	return roles, nil
}

// AdminGrantRole gives a user a role everywhere (not tied to an organization).
func (s *Service) AdminGrantRole(ctx context.Context, meta RequestMeta, actor Actor, userID uuid.UUID, roleKey string) error {
	role, err := s.roleByKey(ctx, s.q, roleKey)
	if err != nil {
		return err
	}
	if _, err := s.q.GetUser(ctx, dbgen.GetUserParams{ID: userID, ProjectID: mustProject(ctx)}); notFound(err) {
		return ErrNotFound
	} else if err != nil {
		return fmt.Errorf("service: load user: %w", err)
	}
	if err := s.q.GrantUserRole(ctx, dbgen.GrantUserRoleParams{ProjectID: mustProject(ctx), UserID: userID, RoleID: role.ID, Now: s.now()}); err != nil {
		return fmt.Errorf("service: grant role: %w", err)
	}
	s.audit(ctx, meta, auditEntry{Actor: actor, Action: "role.granted", TargetType: "user", TargetID: userID.String(), Details: map[string]any{"role": roleKey}})
	s.enforceMFAPolicies(ctx, meta, actor, &userID)
	return nil
}

// AdminRevokeRole removes a global role from a user.
func (s *Service) AdminRevokeRole(ctx context.Context, meta RequestMeta, actor Actor, userID uuid.UUID, roleKey string) error {
	role, err := s.roleByKey(ctx, s.q, roleKey)
	if err != nil {
		return err
	}
	n, err := s.q.RevokeUserRole(ctx, dbgen.RevokeUserRoleParams{ProjectID: mustProject(ctx), UserID: userID, RoleID: role.ID})
	if err != nil {
		return fmt.Errorf("service: revoke role: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	s.audit(ctx, meta, auditEntry{Actor: actor, Action: "role.revoked", TargetType: "user", TargetID: userID.String(), Details: map[string]any{"role": roleKey}})
	return nil
}
