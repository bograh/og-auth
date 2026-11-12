package service

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/og-auth/og-auth/server/internal/db/dbgen"
	ogmail "github.com/og-auth/og-auth/server/internal/mail"
	"github.com/og-auth/og-auth/server/internal/secrettoken"
)

// Hosted (SaaS) mode. Developers sign up on the dashboard (as users of the
// default project) and create a workspace. A workspace owns projects; each
// project is a production and a development environment, which are two
// projects linked by production_id, with separate users, apps and keys.
// Members act in their workspaces' projects only, with scopes from their
// role, and the workspace's plan limits what it can use.

// Workspace roles.
const (
	WorkspaceOwner  = "owner"
	WorkspaceAdmin  = "admin"
	WorkspaceMember = "member"
)

// Project environments.
const (
	EnvProduction  = "production"
	EnvDevelopment = "development"
)

// Plan is what a workspace may use. Zero means no limit.
type Plan struct {
	Name     string
	Projects int
	Members  int
	// MonthlyActiveUsers counts distinct users active this calendar month
	// (UTC) across the workspace's production environments. At the limit,
	// new users can't be created there; existing ones keep signing in.
	MonthlyActiveUsers int
	// DevelopmentUsers caps the users in each development environment.
	DevelopmentUsers int
}

// Plans are the built-in plans. Workspaces buy Pro through Stripe when
// billing is on (billing.go); a deployment operator can set any plan
// through the Admin API.
var Plans = map[string]Plan{
	"free":       {Name: "free", Projects: 2, Members: 3, MonthlyActiveUsers: 10_000, DevelopmentUsers: 100},
	"pro":        {Name: "pro", Projects: 10, Members: 25, MonthlyActiveUsers: 100_000, DevelopmentUsers: 500},
	"enterprise": {Name: "enterprise"},
}

const workspaceInviteTTL = 7 * 24 * time.Hour

var (
	errSelfServeOff    = newError(http.StatusNotFound, "self_serve_disabled", "This deployment doesn't offer self-serve workspaces.")
	errNotInWorkspace  = newError(http.StatusForbidden, "not_in_workspace", "This project isn't part of a workspace you belong to.")
	errWorkspaceRole   = newError(http.StatusForbidden, "workspace_role", "Only the workspace's owners and admins can do this.")
	errLastOwner       = newError(http.StatusConflict, "last_owner", "A workspace needs at least one owner. Make someone else an owner first.")
	errLastProject     = newError(http.StatusConflict, "last_project", "A workspace keeps at least one project. Create another before deleting this one.")
	errAlreadyMember   = newError(http.StatusConflict, "already_member", "This person is already a member of the workspace.")
	errInviteOpen      = newError(http.StatusConflict, "invite_open", "This person already has an open invitation.")
	errWorkspaceLimit  = newError(http.StatusConflict, "workspace_limit", "You've created as many workspaces as this deployment allows.")
	errInviteMismatch  = newError(http.StatusForbidden, "invitation_email_mismatch", "This invitation was sent to a different email address. Sign in with that address to accept it.")
	errNeedsVerifiedID = newError(http.StatusForbidden, "email_not_verified", "Confirm your email address first.")
)

func planLimit(detail string) *Error {
	return newError(http.StatusForbidden, "plan_limit", detail)
}

// PlanOf returns a plan by name, falling back to the free plan.
func PlanOf(name string) Plan {
	if p, ok := Plans[name]; ok {
		return p
	}
	return Plans["free"]
}

// WorkspaceScopes are what a workspace role may do in the workspace's
// projects: owners and admins everything a project admin can, members read.
// Nothing that reaches beyond the project.
func WorkspaceScopes(role string) []string {
	var base []string
	switch role {
	case WorkspaceOwner, WorkspaceAdmin:
		base = OperatorScopes(OperatorAdmin)
	case WorkspaceMember:
		base = OperatorScopes(OperatorViewer)
	default:
		return nil
	}
	return slices.DeleteFunc(base, func(sc string) bool {
		return slices.Contains(instanceScopes, sc) || strings.HasPrefix(sc, "operators:")
	})
}

// --- the admin principal for workspace members ----------------------------

// authenticateWorkspaceMember admits a default-project user without an
// operator role who belongs to at least one workspace.
func (s *Service) authenticateWorkspaceMember(ctx context.Context, p *Principal) (*AdminPrincipal, error) {
	rows, err := s.q.ListUserWorkspaceProjects(ctx, p.User.ID)
	if err != nil {
		return nil, fmt.Errorf("service: load workspace projects: %w", err)
	}
	if len(rows) == 0 {
		return nil, ErrForbidden
	}
	if !p.HasMFA() {
		return nil, ErrMFARequired
	}
	if p.Session.ImpersonatorID != nil || p.Session.Scopes != nil {
		return nil, ErrForbidden
	}
	out := &AdminPrincipal{
		Actor: Actor{Type: "admin", ID: p.User.ID.String()}, restricted: true,
		workspaces: map[uuid.UUID]string{}, projectWorkspace: map[uuid.UUID]uuid.UUID{}, suspended: map[uuid.UUID]bool{},
	}
	for _, r := range rows {
		if r.WorkspaceID == nil {
			continue
		}
		out.projects = append(out.projects, r.ID)
		out.projectWorkspace[r.ID] = *r.WorkspaceID
		out.workspaces[*r.WorkspaceID] = r.Role
		if r.Suspended {
			out.suspended[*r.WorkspaceID] = true
		}
	}
	return out, nil
}

// homeProject is where a workspace member lands without naming a project:
// the first project of a workspace that isn't suspended, if they have one.
func (a *AdminPrincipal) homeProject() uuid.UUID {
	for _, id := range a.projects {
		if !a.suspended[a.projectWorkspace[id]] {
			return id
		}
	}
	return a.projects[0]
}

// enterWorkspace enters the workspace of project, refusing a suspended one.
func (a *AdminPrincipal) enterWorkspace(project uuid.UUID) error {
	a.enterWorkspaceOf(project)
	if a.workspaces != nil && a.suspended[a.workspace] {
		return errWorkspaceSuspended
	}
	return nil
}

// enterWorkspaceOf gives a workspace member the scopes of their role in the
// workspace that owns project. Operators and API keys are unaffected.
func (a *AdminPrincipal) enterWorkspaceOf(project uuid.UUID) {
	if a.workspaces == nil {
		return
	}
	ws := a.projectWorkspace[project]
	a.workspace, a.workspaceRole = ws, a.workspaces[ws]
	a.scopes = WorkspaceScopes(a.workspaceRole)
}

// Workspace returns the workspace the request acts in, for members.
func (a *AdminPrincipal) Workspace() (uuid.UUID, bool) {
	return a.workspace, a.workspace != uuid.Nil
}

// WorkspaceManager reports whether the caller may manage the current
// workspace's projects and members.
func (a *AdminPrincipal) WorkspaceManager() bool {
	return a.workspace != uuid.Nil && (a.workspaceRole == WorkspaceOwner || a.workspaceRole == WorkspaceAdmin)
}

// --- self-serve ------------------------------------------------------------

// SelfServe reports whether people can create their own workspaces.
func (s *Service) SelfServe() bool { return s.Config.SaaS.Enabled }

// MyWorkspace is a workspace the caller belongs to.
type MyWorkspace = dbgen.ListUserWorkspacesRow

// ListMyWorkspaces lists the caller's workspaces with their role.
func (s *Service) ListMyWorkspaces(ctx context.Context, p *Principal) ([]MyWorkspace, error) {
	if p.User.ProjectID != DefaultProjectID {
		return nil, nil
	}
	rows, err := s.q.ListUserWorkspaces(ctx, p.User.ID)
	if err != nil {
		return nil, fmt.Errorf("service: list workspaces: %w", err)
	}
	return rows, nil
}

// dashboardAccount checks that p is a dashboard account acting for itself.
func dashboardAccount(p *Principal) error {
	if p.User.ProjectID != DefaultProjectID || p.Session.ImpersonatorID != nil || p.Session.Scopes != nil {
		return ErrForbidden
	}
	if p.User.EmailVerifiedAt == nil {
		return errNeedsVerifiedID
	}
	return nil
}

func checkWorkspaceName(raw string) (string, *Error) {
	name := strings.TrimSpace(raw)
	if name == "" || len(name) > 100 {
		return "", validationError(FieldError{Field: "name", Message: "Enter a name of up to 100 characters."})
	}
	return name, nil
}

// CreateWorkspace creates a workspace owned by the caller, with a first
// project (production and development) of the same name.
func (s *Service) CreateWorkspace(ctx context.Context, meta RequestMeta, p *Principal, rawName string) (MyWorkspace, error) {
	if !s.SelfServe() {
		return MyWorkspace{}, errSelfServeOff
	}
	if err := dashboardAccount(p); err != nil {
		return MyWorkspace{}, err
	}
	name, verr := checkWorkspaceName(rawName)
	if verr != nil {
		return MyWorkspace{}, verr
	}
	var (
		ws   dbgen.Workspace
		prod dbgen.Project
	)
	err := s.inTx(ctx, func(t *txScope) error {
		// One account's creations go one at a time, so the cap holds.
		if err := t.q.LockSlug(ctx, dbgen.LockSlugParams{Scope: "workspace-owner", Base: p.User.ID.String()}); err != nil {
			return err
		}
		n, err := t.q.CountWorkspacesCreatedBy(ctx, &p.User.ID)
		if err != nil {
			return err
		}
		if int(n) >= s.Config.SaaS.MaxWorkspacesPerUser {
			return errWorkspaceLimit
		}
		base := slugify(name, "workspace")
		if err := t.q.LockSlug(ctx, dbgen.LockSlugParams{Scope: "workspace", Base: base}); err != nil {
			return err
		}
		taken, err := t.q.WorkspaceSlugsLike(ctx, base)
		if err != nil {
			return err
		}
		now := s.now()
		if ws, err = t.q.CreateWorkspace(ctx, dbgen.CreateWorkspaceParams{ID: newID(), Slug: freeSlug(base, taken), Name: name, CreatedBy: &p.User.ID, Now: now}); err != nil {
			return err
		}
		if err := t.q.AddWorkspaceMember(ctx, dbgen.AddWorkspaceMemberParams{WorkspaceID: ws.ID, UserID: p.User.ID, Role: WorkspaceOwner, Now: now}); err != nil {
			return err
		}
		prod, err = s.createProjectPair(ctx, t, ws.ID, name)
		return err
	})
	if err != nil {
		return MyWorkspace{}, err
	}
	s.audit(WithProject(ctx, prod.ID), meta, auditEntry{Actor: userActor(p.User.ID), Action: "workspace.created", TargetType: "workspace", TargetID: ws.ID.String(),
		Details: map[string]any{"slug": ws.Slug}})
	return MyWorkspace{ID: ws.ID, Slug: ws.Slug, Name: ws.Name, Plan: ws.Plan, CreatedBy: ws.CreatedBy, CreatedAt: ws.CreatedAt, UpdatedAt: ws.UpdatedAt, Role: WorkspaceOwner}, nil
}

// createProjectPair creates a project's production environment and its
// development twin, with slugs made from name ("acme", "acme-dev"), and
// returns the production one.
func (s *Service) createProjectPair(ctx context.Context, t *txScope, ws uuid.UUID, name string) (prod dbgen.Project, err error) {
	pick := func(base string) (string, error) {
		if err := t.q.LockSlug(ctx, dbgen.LockSlugParams{Scope: "project", Base: base}); err != nil {
			return "", err
		}
		taken, err := t.q.ProjectSlugsLike(ctx, base)
		if err != nil {
			return "", err
		}
		return freeSlug(base, taken), nil
	}
	slug, err := pick(slugify(name, "project"))
	if err != nil {
		return prod, err
	}
	now := s.now()
	prod, err = t.q.CreateWorkspaceProject(ctx, dbgen.CreateWorkspaceProjectParams{ID: newID(), Slug: slug, Name: name, WorkspaceID: &ws, Environment: EnvProduction, Now: now})
	if err != nil {
		return prod, err
	}
	devSlug, err := pick(strings.TrimRight(slug[:min(len(slug), maxSlugLen-4)], "-") + "-dev")
	if err != nil {
		return prod, err
	}
	_, err = t.q.CreateWorkspaceProject(ctx, dbgen.CreateWorkspaceProjectParams{ID: newID(), Slug: devSlug, Name: name, WorkspaceID: &ws, Environment: EnvDevelopment, ProductionID: &prod.ID, Now: now})
	return prod, err
}

// AcceptWorkspaceInvite adds the caller to the workspace they were invited
// to, if the invitation was sent to their (verified) address.
func (s *Service) AcceptWorkspaceInvite(ctx context.Context, meta RequestMeta, p *Principal, raw string) (MyWorkspace, error) {
	if raw == "" || len(raw) > 512 {
		return MyWorkspace{}, ErrInvalidToken
	}
	if err := dashboardAccount(p); err != nil {
		return MyWorkspace{}, err
	}
	var (
		ws  dbgen.Workspace
		inv dbgen.WorkspaceInvite
	)
	err := s.inTx(ctx, func(t *txScope) error {
		var err error
		inv, err = t.q.GetWorkspaceInviteByHashForUpdate(ctx, secrettoken.Hash(raw))
		if notFound(err) {
			return ErrInvalidToken
		} else if err != nil {
			return fmt.Errorf("service: load invitation: %w", err)
		}
		now := s.now()
		if inv.AcceptedAt != nil || !now.Before(inv.ExpiresAt) {
			return ErrInvalidToken
		}
		if !sameEmail(inv.Email, p.User.Email) {
			return errInviteMismatch
		}
		if ws, err = t.q.GetWorkspace(ctx, inv.WorkspaceID); err != nil {
			return ErrInvalidToken
		}
		if err := t.q.AddWorkspaceMember(ctx, dbgen.AddWorkspaceMemberParams{WorkspaceID: ws.ID, UserID: p.User.ID, Role: inv.Role, Now: now}); err != nil {
			return fmt.Errorf("service: add member: %w", err)
		}
		return t.q.AcceptWorkspaceInvite(ctx, dbgen.AcceptWorkspaceInviteParams{ID: inv.ID, Now: &now})
	})
	if err != nil {
		return MyWorkspace{}, err
	}
	s.audit(instanceScope(ctx), meta, auditEntry{Actor: userActor(p.User.ID), Action: "workspace.joined", TargetType: "workspace", TargetID: ws.ID.String(),
		Details: map[string]any{"role": inv.Role}})
	return MyWorkspace{ID: ws.ID, Slug: ws.Slug, Name: ws.Name, Plan: ws.Plan, CreatedBy: ws.CreatedBy, CreatedAt: ws.CreatedAt, UpdatedAt: ws.UpdatedAt, Role: inv.Role}, nil
}

// --- the current workspace (Admin API, members) ----------------------------

// WorkspaceUsage is a workspace with its plan and what it uses of it.
type WorkspaceUsage struct {
	Workspace          dbgen.Workspace
	Role               string
	Plan               Plan
	Projects           int
	Members            int
	MonthlyActiveUsers int
	// ByProject is each production environment's monthly active users.
	ByProject map[uuid.UUID]int
	Billing   Billing
}

// monthDate is the first day of t's month (UTC), as a SQL date.
func monthDate(t time.Time) pgtype.Date {
	t = t.UTC()
	return pgtype.Date{Time: time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC), Valid: true}
}

func (s *Service) currentWorkspace(p *AdminPrincipal) (uuid.UUID, error) {
	ws, ok := p.Workspace()
	if !ok {
		return uuid.Nil, errNotInWorkspace
	}
	return ws, nil
}

// CurrentWorkspace returns the workspace the request acts in, with usage.
func (s *Service) CurrentWorkspace(ctx context.Context, p *AdminPrincipal) (WorkspaceUsage, error) {
	id, err := s.currentWorkspace(p)
	if err != nil {
		return WorkspaceUsage{}, err
	}
	ws, err := s.q.GetWorkspace(ctx, id)
	if err != nil {
		return WorkspaceUsage{}, fmt.Errorf("service: load workspace: %w", err)
	}
	out := WorkspaceUsage{Workspace: ws, Role: p.workspaceRole, Plan: PlanOf(ws.Plan), ByProject: map[uuid.UUID]int{}, Billing: s.billingOf(ws, p.workspaceRole)}
	now := s.now()
	projects, err := s.q.CountWorkspaceProjects(ctx, &id)
	if err != nil {
		return out, fmt.Errorf("service: count projects: %w", err)
	}
	members, err := s.q.ListWorkspaceMembers(ctx, id)
	if err != nil {
		return out, fmt.Errorf("service: count members: %w", err)
	}
	mau, err := s.q.CountWorkspaceMonthlyActiveUsers(ctx, dbgen.CountWorkspaceMonthlyActiveUsersParams{WorkspaceID: &id, Since: monthDate(now)})
	if err != nil {
		return out, fmt.Errorf("service: count active users: %w", err)
	}
	byProject, err := s.q.WorkspaceMonthlyActiveUsersByProject(ctx, dbgen.WorkspaceMonthlyActiveUsersByProjectParams{WorkspaceID: &id, Since: monthDate(now)})
	if err != nil {
		return out, fmt.Errorf("service: count active users: %w", err)
	}
	for _, r := range byProject {
		out.ByProject[r.ID] = int(r.Users)
	}
	out.Projects, out.Members, out.MonthlyActiveUsers = int(projects), len(members), int(mau)
	return out, nil
}

// RenameWorkspace renames the current workspace.
func (s *Service) RenameWorkspace(ctx context.Context, meta RequestMeta, p *AdminPrincipal, rawName string) (dbgen.Workspace, error) {
	id, err := s.currentWorkspace(p)
	if err != nil {
		return dbgen.Workspace{}, err
	}
	if !p.WorkspaceManager() {
		return dbgen.Workspace{}, errWorkspaceRole
	}
	name, verr := checkWorkspaceName(rawName)
	if verr != nil {
		return dbgen.Workspace{}, verr
	}
	ws, err := s.q.RenameWorkspace(ctx, dbgen.RenameWorkspaceParams{ID: id, Name: name, Now: s.now()})
	if err != nil {
		return ws, fmt.Errorf("service: rename workspace: %w", err)
	}
	s.audit(ctx, meta, auditEntry{Actor: p.Actor, Action: "workspace.renamed", TargetType: "workspace", TargetID: id.String()})
	return ws, nil
}

// WorkspaceMembers lists the current workspace's members and open invitations.
func (s *Service) WorkspaceMembers(ctx context.Context, p *AdminPrincipal) ([]dbgen.ListWorkspaceMembersRow, []dbgen.ListWorkspaceInvitesRow, error) {
	id, err := s.currentWorkspace(p)
	if err != nil {
		return nil, nil, err
	}
	members, err := s.q.ListWorkspaceMembers(ctx, id)
	if err != nil {
		return nil, nil, fmt.Errorf("service: list members: %w", err)
	}
	invites, err := s.q.ListWorkspaceInvites(ctx, dbgen.ListWorkspaceInvitesParams{WorkspaceID: id, Now: s.now()})
	if err != nil {
		return nil, nil, fmt.Errorf("service: list invitations: %w", err)
	}
	return members, invites, nil
}

// InviteToWorkspace emails an invitation to join the current workspace.
// The link opens the dashboard; the token travels in the URL fragment, so
// it's never sent to a server or in a Referer header.
func (s *Service) InviteToWorkspace(ctx context.Context, meta RequestMeta, p *AdminPrincipal, rawEmail, role string) (dbgen.WorkspaceInvite, error) {
	id, err := s.currentWorkspace(p)
	if err != nil {
		return dbgen.WorkspaceInvite{}, err
	}
	if !p.WorkspaceManager() {
		return dbgen.WorkspaceInvite{}, errWorkspaceRole
	}
	email, ok := normalizeEmail(rawEmail)
	if !ok {
		return dbgen.WorkspaceInvite{}, validationError(FieldError{Field: "email", Message: "Enter a valid email address."})
	}
	if role != WorkspaceAdmin && role != WorkspaceMember {
		return dbgen.WorkspaceInvite{}, validationError(FieldError{Field: "role", Message: "Invite people as an admin or a member."})
	}
	var inv dbgen.WorkspaceInvite
	err = s.inTx(ctx, func(t *txScope) error {
		ws, err := t.q.LockWorkspace(ctx, id)
		if err != nil {
			return fmt.Errorf("service: load workspace: %w", err)
		}
		now := s.now()
		members, err := t.q.ListWorkspaceMembers(ctx, id)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(members, func(m dbgen.ListWorkspaceMembersRow) bool { return sameEmail(m.Email, email) }) {
			return errAlreadyMember
		}
		if open, err := t.q.OpenInviteExists(ctx, dbgen.OpenInviteExistsParams{WorkspaceID: id, Email: email, Now: now}); err != nil {
			return err
		} else if open {
			return errInviteOpen
		}
		seats, err := t.q.CountWorkspaceSeats(ctx, dbgen.CountWorkspaceSeatsParams{WorkspaceID: id, Now: now})
		if err != nil {
			return err
		}
		if plan := PlanOf(ws.Plan); plan.Members > 0 && int(seats) >= plan.Members {
			return planLimit(fmt.Sprintf("The %s plan includes %d members, counting open invitations.", plan.Name, plan.Members))
		}
		token, hash := secrettoken.NewOpaque()
		var invitedBy *uuid.UUID
		if u, err := uuid.Parse(p.Actor.ID); err == nil {
			invitedBy = &u
		}
		if inv, err = t.q.CreateWorkspaceInvite(ctx, dbgen.CreateWorkspaceInviteParams{ID: newID(), WorkspaceID: id, Email: email, Role: role,
			TokenHash: hash, InvitedBy: invitedBy, Now: now, ExpiresAt: now.Add(workspaceInviteTTL)}); err != nil {
			return fmt.Errorf("service: create invitation: %w", err)
		}
		data := ogmail.Data{AppName: "Og-Auth", Detail: ws.Name, ExpiresIn: "7 days",
			Link: strings.TrimRight(s.Config.Issuer(), "/") + "/dashboard/#/invite/" + token}
		// Sent as the platform, not as the tenant project the request is in.
		return s.Email.EnqueueEmail(WithProject(ctx, DefaultProjectID), t.tx, email, ogmail.KindOrgInvitation, data)
	})
	if err != nil {
		return inv, err
	}
	s.audit(ctx, meta, auditEntry{Actor: p.Actor, Action: "workspace.invited", TargetType: "workspace", TargetID: id.String(),
		Details: map[string]any{"role": role}})
	return inv, nil
}

// RevokeWorkspaceInvite withdraws an open invitation.
func (s *Service) RevokeWorkspaceInvite(ctx context.Context, meta RequestMeta, p *AdminPrincipal, inviteID uuid.UUID) error {
	id, err := s.currentWorkspace(p)
	if err != nil {
		return err
	}
	if !p.WorkspaceManager() {
		return errWorkspaceRole
	}
	n, err := s.q.DeleteWorkspaceInvite(ctx, dbgen.DeleteWorkspaceInviteParams{ID: inviteID, WorkspaceID: id})
	if err != nil {
		return fmt.Errorf("service: revoke invitation: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	s.audit(ctx, meta, auditEntry{Actor: p.Actor, Action: "workspace.invitation_revoked", TargetType: "workspace", TargetID: id.String()})
	return nil
}

// SetWorkspaceMemberRole changes a member's role. Only owners make or
// unmake owners, and the last owner stays one.
func (s *Service) SetWorkspaceMemberRole(ctx context.Context, meta RequestMeta, p *AdminPrincipal, userID uuid.UUID, role string) error {
	id, err := s.currentWorkspace(p)
	if err != nil {
		return err
	}
	if !p.WorkspaceManager() {
		return errWorkspaceRole
	}
	if role != WorkspaceOwner && role != WorkspaceAdmin && role != WorkspaceMember {
		return validationError(FieldError{Field: "role", Message: "Choose owner, admin or member."})
	}
	err = s.inTx(ctx, func(t *txScope) error {
		if _, err := t.q.LockWorkspace(ctx, id); err != nil {
			return err
		}
		m, err := t.q.GetWorkspaceMemberForUpdate(ctx, dbgen.GetWorkspaceMemberForUpdateParams{WorkspaceID: id, UserID: userID})
		if notFound(err) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if (role == WorkspaceOwner || m.Role == WorkspaceOwner) && p.workspaceRole != WorkspaceOwner {
			return newError(http.StatusForbidden, "workspace_role", "Only owners can make or unmake owners.")
		}
		if m.Role == WorkspaceOwner && role != WorkspaceOwner {
			if n, err := t.q.CountWorkspaceOwners(ctx, id); err != nil {
				return err
			} else if n <= 1 {
				return errLastOwner
			}
		}
		return t.q.SetWorkspaceMemberRole(ctx, dbgen.SetWorkspaceMemberRoleParams{WorkspaceID: id, UserID: userID, Role: role})
	})
	if err != nil {
		return err
	}
	s.audit(ctx, meta, auditEntry{Actor: p.Actor, Action: "workspace.member_role_set", TargetType: "user", TargetID: userID.String(),
		Details: map[string]any{"role": role, "workspace_id": id}})
	return nil
}

// RemoveWorkspaceMember removes a member (or lets a member leave). Admins
// can't remove owners; the last owner can't go.
func (s *Service) RemoveWorkspaceMember(ctx context.Context, meta RequestMeta, p *AdminPrincipal, userID uuid.UUID) error {
	id, err := s.currentWorkspace(p)
	if err != nil {
		return err
	}
	self := p.Actor.ID == userID.String()
	if !self && !p.WorkspaceManager() {
		return errWorkspaceRole
	}
	err = s.inTx(ctx, func(t *txScope) error {
		if _, err := t.q.LockWorkspace(ctx, id); err != nil {
			return err
		}
		m, err := t.q.GetWorkspaceMemberForUpdate(ctx, dbgen.GetWorkspaceMemberForUpdateParams{WorkspaceID: id, UserID: userID})
		if notFound(err) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if m.Role == WorkspaceOwner {
			if !self && p.workspaceRole != WorkspaceOwner {
				return newError(http.StatusForbidden, "workspace_role", "Only owners can remove owners.")
			}
			if n, err := t.q.CountWorkspaceOwners(ctx, id); err != nil {
				return err
			} else if n <= 1 {
				return errLastOwner
			}
		}
		_, err = t.q.RemoveWorkspaceMember(ctx, dbgen.RemoveWorkspaceMemberParams{WorkspaceID: id, UserID: userID})
		return err
	})
	if err != nil {
		return err
	}
	s.audit(ctx, meta, auditEntry{Actor: p.Actor, Action: "workspace.member_removed", TargetType: "user", TargetID: userID.String(),
		Details: map[string]any{"workspace_id": id}})
	return nil
}

// --- workspace projects ----------------------------------------------------

// createWorkspaceProject adds a project (both environments) to the current
// workspace, within the plan.
func (s *Service) createWorkspaceProject(ctx context.Context, meta RequestMeta, p *AdminPrincipal, name string) (dbgen.Project, error) {
	id, err := s.currentWorkspace(p)
	if err != nil {
		return dbgen.Project{}, err
	}
	if !p.WorkspaceManager() {
		return dbgen.Project{}, errWorkspaceRole
	}
	var prod dbgen.Project
	err = s.inTx(ctx, func(t *txScope) error {
		ws, err := t.q.LockWorkspace(ctx, id)
		if err != nil {
			return err
		}
		n, err := t.q.CountWorkspaceProjects(ctx, &id)
		if err != nil {
			return err
		}
		if plan := PlanOf(ws.Plan); plan.Projects > 0 && int(n) >= plan.Projects {
			return planLimit(fmt.Sprintf("The %s plan includes %d projects.", plan.Name, plan.Projects))
		}
		prod, err = s.createProjectPair(ctx, t, id, name)
		return err
	})
	if err != nil {
		return prod, err
	}
	s.audit(WithProject(ctx, prod.ID), meta, auditEntry{Actor: p.Actor, Action: "project.created", TargetType: "project", TargetID: prod.ID.String(),
		Details: map[string]any{"slug": prod.Slug, "workspace_id": id}})
	return prod, nil
}

// workspaceProject checks that a workspace manager may change project, and
// returns its production environment (where changes to the pair start).
func (s *Service) workspaceProject(ctx context.Context, p *AdminPrincipal, project uuid.UUID) (dbgen.Project, error) {
	ws, ok := p.projectWorkspace[project]
	if !ok {
		return dbgen.Project{}, errProjectAccess
	}
	if r := p.workspaces[ws]; r != WorkspaceOwner && r != WorkspaceAdmin {
		return dbgen.Project{}, errWorkspaceRole
	}
	proj, err := s.q.GetProject(ctx, project)
	if err != nil {
		return proj, fmt.Errorf("service: load project: %w", err)
	}
	if proj.ProductionID != nil {
		return s.q.GetProject(ctx, *proj.ProductionID)
	}
	return proj, nil
}

// renameWorkspaceProject renames both environments of a project.
func (s *Service) renameWorkspaceProject(ctx context.Context, meta RequestMeta, p *AdminPrincipal, project uuid.UUID, name *string) (dbgen.Project, error) {
	prod, err := s.workspaceProject(ctx, p, project)
	if err != nil || name == nil {
		return prod, err
	}
	err = s.inTx(ctx, func(t *txScope) error {
		ids, err := pairIDs(ctx, t.q, prod.ID)
		if err != nil {
			return err
		}
		for _, id := range ids {
			if _, err := t.q.UpdateProject(ctx, dbgen.UpdateProjectParams{ID: id, Name: name, Now: s.now()}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return prod, fmt.Errorf("service: rename project: %w", err)
	}
	s.audit(WithProject(ctx, prod.ID), meta, auditEntry{Actor: p.Actor, Action: "project.updated", TargetType: "project", TargetID: prod.ID.String()})
	return s.q.GetProject(ctx, project)
}

// pairIDs returns a production project and its development twin.
func pairIDs(ctx context.Context, q *dbgen.Queries, prod uuid.UUID) ([]uuid.UUID, error) {
	ids := []uuid.UUID{prod}
	dev, err := q.GetDevelopmentProject(ctx, &prod)
	if notFound(err) {
		return ids, nil
	} else if err != nil {
		return nil, err
	}
	return append(ids, dev.ID), nil
}

// --- deployment operators --------------------------------------------------

// AdminSetWorkspacePlan changes a workspace's plan.
func (s *Service) AdminSetWorkspacePlan(ctx context.Context, meta RequestMeta, p *AdminPrincipal, id uuid.UUID, plan string) (dbgen.Workspace, error) {
	if !p.platformOperator() {
		return dbgen.Workspace{}, ErrForbidden
	}
	if _, ok := Plans[plan]; !ok {
		return dbgen.Workspace{}, validationError(FieldError{Field: "plan", Message: "Choose free, pro or enterprise."})
	}
	ws, err := s.q.SetWorkspacePlan(ctx, dbgen.SetWorkspacePlanParams{ID: id, Plan: plan, Now: s.now()})
	if notFound(err) {
		return ws, ErrNotFound
	} else if err != nil {
		return ws, fmt.Errorf("service: set plan: %w", err)
	}
	s.hot.quota.clear()
	s.audit(instanceScope(ctx), meta, auditEntry{Actor: p.Actor, Action: "workspace.plan_set", TargetType: "workspace", TargetID: id.String(),
		Details: map[string]any{"plan": plan}})
	return ws, nil
}

// --- plan limits on users --------------------------------------------------

// createUser is the only way users are created: it applies the plan of the
// project's workspace before inserting. Projects outside a workspace have
// no limits.
func (s *Service) createUser(ctx context.Context, q *dbgen.Queries, params dbgen.CreateUserParams) (dbgen.User, error) {
	if err := s.admitNewUser(ctx, q, params.ProjectID); err != nil {
		return dbgen.User{}, err
	}
	return q.CreateUser(ctx, params)
}

func (s *Service) admitNewUser(ctx context.Context, q *dbgen.Queries, project uuid.UUID) error {
	info, ok := s.hot.quota.get(project)
	if !ok {
		var err error
		if info, err = q.ProjectQuotaInfo(ctx, project); err != nil {
			return fmt.Errorf("service: load project plan: %w", err)
		}
		s.hot.quota.put(project, info)
	}
	if info.WorkspaceID == nil {
		return nil
	}
	planName := ""
	if info.Plan != nil {
		planName = *info.Plan
	}
	plan := PlanOf(planName)
	if info.Environment == EnvDevelopment {
		if plan.DevelopmentUsers == 0 {
			return nil
		}
		n, err := q.CountProjectUsers(ctx, project)
		if err != nil {
			return fmt.Errorf("service: count users: %w", err)
		}
		if int(n) >= plan.DevelopmentUsers {
			return planLimit(fmt.Sprintf("Development environments hold up to %d users on the %s plan.", plan.DevelopmentUsers, plan.Name))
		}
		return nil
	}
	if plan.MonthlyActiveUsers == 0 {
		return nil
	}
	mau, ok := s.hot.mau.get(*info.WorkspaceID)
	if !ok {
		n, err := q.CountWorkspaceMonthlyActiveUsers(ctx, dbgen.CountWorkspaceMonthlyActiveUsersParams{WorkspaceID: info.WorkspaceID, Since: monthDate(s.now())})
		if err != nil {
			return fmt.Errorf("service: count active users: %w", err)
		}
		mau = int(n)
		// Cache only well below the limit; near it, every check counts
		// afresh so the limit is exact.
		if mau < plan.MonthlyActiveUsers-max(plan.MonthlyActiveUsers/10, 1) {
			s.hot.mau.put(*info.WorkspaceID, mau)
		}
	}
	if mau >= plan.MonthlyActiveUsers {
		return planLimit(fmt.Sprintf("This app has reached its plan's %d monthly active users. New sign-ups resume next month or after an upgrade.", plan.MonthlyActiveUsers))
	}
	return nil
}

// MyCurrentWorkspace returns the workspace of the current project and the
// caller's role in it, or nil for operators and API keys.
func (s *Service) MyCurrentWorkspace(ctx context.Context, p *AdminPrincipal) (*MyWorkspace, error) {
	id, ok := p.Workspace()
	if !ok {
		return nil, nil
	}
	ws, err := s.q.GetWorkspace(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("service: load workspace: %w", err)
	}
	return &MyWorkspace{ID: ws.ID, Slug: ws.Slug, Name: ws.Name, Plan: ws.Plan, CreatedBy: ws.CreatedBy, CreatedAt: ws.CreatedAt, UpdatedAt: ws.UpdatedAt, Role: p.workspaceRole}, nil
}
