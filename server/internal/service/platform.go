package service

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/og-auth/og-auth/server/internal/db/dbgen"
)

// The platform console (hosted mode): the deployment's own operators look
// across every customer workspace, change plans, suspend and delete
// workspaces, and search dashboard accounts. Only unrestricted operators
// (and default-project keys with projects:manage) get in; workspace members
// and operators limited to projects never do. Deleting a workspace takes an
// operator owner.

var (
	errWorkspaceSuspended = newError(http.StatusForbidden, "workspace_suspended", "This workspace is suspended. Contact the service's support to restore it.")
	errProjectSuspended   = newError(http.StatusForbidden, "project_suspended", "This app is unavailable at the moment.")
	errPlatformOwner      = newError(http.StatusForbidden, "owner_required", "Only the deployment's owners can delete a workspace.")
	errConfirmSlug        = newError(http.StatusUnprocessableEntity, "confirmation_mismatch", "Type the workspace's slug to confirm.")
)

const (
	platformTrendDays    = 30
	maxSuspendReasonLen  = 500
	maxPlatformQueryLen  = 200
	maxAccountSearchRows = 50
)

// platformOperator reports whether the caller may use the platform console.
func (a *AdminPrincipal) platformOperator() bool {
	return a.canManageProjects() && !a.restricted && a.workspaces == nil
}

// --- suspension on the end-user paths -------------------------------------

// checkProjectActive refuses end-user flows in a project whose workspace is
// suspended. It's on the refresh path, so the answer is cached per project
// like the app and the revocation epoch (GAP-018); this node forgets it as
// soon as it suspends or lifts a suspension, other nodes within hotCacheTTL.
func (s *Service) checkProjectActive(ctx context.Context, q *dbgen.Queries, project uuid.UUID) error {
	suspended, ok := s.hot.suspended.get(project)
	if !ok {
		var err error
		suspended, err = q.ProjectSuspended(ctx, project)
		if notFound(err) {
			suspended, err = false, nil
		}
		if err != nil {
			return fmt.Errorf("service: load project suspension: %w", err)
		}
		s.hot.suspended.put(project, suspended)
	}
	if suspended {
		return errProjectSuspended
	}
	return nil
}

// --- overview --------------------------------------------------------------

// DayCount is a count for one UTC day.
type DayCount struct {
	Day   time.Time
	Count int
}

// PlatformOverview is the business at a glance.
type PlatformOverview struct {
	Workspaces    int
	Suspended     int
	ByPlan        map[string]int
	NewWorkspaces []DayCount // the last platformTrendDays days, oldest first, today included
	Accounts      int
	// MonthlyActiveUsers counts distinct users active this calendar month
	// (UTC) across every workspace's production environments.
	MonthlyActiveUsers int
	Top                []dbgen.PlatformTopWorkspacesByMAURow
}

// PlatformOverview returns totals across every workspace.
func (s *Service) PlatformOverview(ctx context.Context, p *AdminPrincipal) (PlatformOverview, error) {
	out := PlatformOverview{ByPlan: map[string]int{}}
	if !p.platformOperator() {
		return out, ErrForbidden
	}
	for name := range Plans {
		out.ByPlan[name] = 0
	}
	plans, err := s.q.PlatformWorkspacesByPlan(ctx)
	if err != nil {
		return out, fmt.Errorf("service: count workspaces: %w", err)
	}
	for _, r := range plans {
		out.ByPlan[r.Plan] += int(r.Workspaces)
		out.Workspaces += int(r.Workspaces)
		out.Suspended += int(r.Suspended)
	}
	now := s.now().UTC()
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	first := today.AddDate(0, 0, -(platformTrendDays - 1))
	days, err := s.q.PlatformNewWorkspacesByDay(ctx, first)
	if err != nil {
		return out, fmt.Errorf("service: count new workspaces: %w", err)
	}
	byDay := map[time.Time]int{}
	for _, d := range days {
		byDay[d.Day.Time] = int(d.Workspaces)
	}
	out.NewWorkspaces = make([]DayCount, platformTrendDays)
	for i := range out.NewWorkspaces {
		day := first.AddDate(0, 0, i)
		out.NewWorkspaces[i] = DayCount{Day: day, Count: byDay[day]}
	}
	accounts, err := s.q.CountProjectUsers(ctx, DefaultProjectID)
	if err != nil {
		return out, fmt.Errorf("service: count accounts: %w", err)
	}
	out.Accounts = int(accounts)
	mau, err := s.q.PlatformMonthlyActiveUsers(ctx, monthDate(now))
	if err != nil {
		return out, fmt.Errorf("service: count active users: %w", err)
	}
	out.MonthlyActiveUsers = int(mau)
	if out.Top, err = s.q.PlatformTopWorkspacesByMAU(ctx, monthDate(now)); err != nil {
		return out, fmt.Errorf("service: top workspaces: %w", err)
	}
	return out, nil
}

// --- workspaces ------------------------------------------------------------

// WorkspaceFilter narrows the workspace list.
type WorkspaceFilter struct {
	Query     string // in the name, the slug or a member's email
	Suspended *bool
}

// AdminListWorkspaces lists every workspace, for the deployment's operators.
func (s *Service) AdminListWorkspaces(ctx context.Context, p *AdminPrincipal, f WorkspaceFilter) ([]dbgen.PlatformListWorkspacesRow, error) {
	if !p.platformOperator() {
		return nil, ErrForbidden
	}
	q := strings.TrimSpace(f.Query)
	if len(q) > maxPlatformQueryLen {
		return nil, validationError(FieldError{Field: "q", Message: fmt.Sprintf("Search for up to %d characters.", maxPlatformQueryLen)})
	}
	rows, err := s.q.PlatformListWorkspaces(ctx, dbgen.PlatformListWorkspacesParams{Query: q, Suspended: f.Suspended})
	if err != nil {
		return nil, fmt.Errorf("service: list workspaces: %w", err)
	}
	return rows, nil
}

// PlatformProject is a workspace project: its production environment and
// development twin, with their user counts.
type PlatformProject struct {
	Production         dbgen.Project
	Development        *dbgen.Project
	ProductionUsers    int
	DevelopmentUsers   int
	MonthlyActiveUsers int
}

// PlatformWorkspace is everything the console shows about one workspace.
type PlatformWorkspace struct {
	Workspace          dbgen.Workspace
	Plan               Plan
	Members            []dbgen.ListWorkspaceMembersRow
	Invites            []dbgen.ListWorkspaceInvitesRow
	Projects           []PlatformProject
	MonthlyActiveUsers int
}

// PlatformGetWorkspace returns a workspace with its members, projects and
// usage.
func (s *Service) PlatformGetWorkspace(ctx context.Context, p *AdminPrincipal, id uuid.UUID) (PlatformWorkspace, error) {
	var out PlatformWorkspace
	if !p.platformOperator() {
		return out, ErrForbidden
	}
	ws, err := s.q.GetWorkspace(ctx, id)
	if notFound(err) {
		return out, ErrNotFound
	} else if err != nil {
		return out, fmt.Errorf("service: load workspace: %w", err)
	}
	out.Workspace, out.Plan = ws, PlanOf(ws.Plan)
	now := s.now()
	if out.Members, err = s.q.ListWorkspaceMembers(ctx, id); err != nil {
		return out, fmt.Errorf("service: list members: %w", err)
	}
	if out.Invites, err = s.q.ListWorkspaceInvites(ctx, dbgen.ListWorkspaceInvitesParams{WorkspaceID: id, Now: now}); err != nil {
		return out, fmt.Errorf("service: list invitations: %w", err)
	}
	projects, err := s.q.ListWorkspaceProjects(ctx, &id)
	if err != nil {
		return out, fmt.Errorf("service: list projects: %w", err)
	}
	counts, err := s.q.PlatformWorkspaceProjectUsers(ctx, &id)
	if err != nil {
		return out, fmt.Errorf("service: count users: %w", err)
	}
	users := map[uuid.UUID]int{}
	for _, c := range counts {
		users[c.ID] = int(c.Users)
	}
	active, err := s.q.WorkspaceMonthlyActiveUsersByProject(ctx, dbgen.WorkspaceMonthlyActiveUsersByProjectParams{WorkspaceID: &id, Since: monthDate(now)})
	if err != nil {
		return out, fmt.Errorf("service: count active users: %w", err)
	}
	mau := map[uuid.UUID]int{}
	for _, a := range active {
		mau[a.ID] = int(a.Users)
	}
	total, err := s.q.CountWorkspaceMonthlyActiveUsers(ctx, dbgen.CountWorkspaceMonthlyActiveUsersParams{WorkspaceID: &id, Since: monthDate(now)})
	if err != nil {
		return out, fmt.Errorf("service: count active users: %w", err)
	}
	out.MonthlyActiveUsers = int(total)
	index := map[uuid.UUID]int{}
	for _, proj := range projects {
		if proj.ProductionID == nil {
			index[proj.ID] = len(out.Projects)
			out.Projects = append(out.Projects, PlatformProject{Production: proj, ProductionUsers: users[proj.ID], MonthlyActiveUsers: mau[proj.ID]})
		}
	}
	for _, proj := range projects {
		if proj.ProductionID == nil {
			continue
		}
		if i, ok := index[*proj.ProductionID]; ok {
			dev := proj
			out.Projects[i].Development, out.Projects[i].DevelopmentUsers = &dev, users[proj.ID]
		}
	}
	return out, nil
}

// SuspendWorkspace suspends a workspace: its members lose the Admin API and
// its projects' end users can't sign up, sign in or refresh. Sessions are
// kept, so lifting the suspension restores everything as it was.
func (s *Service) SuspendWorkspace(ctx context.Context, meta RequestMeta, p *AdminPrincipal, id uuid.UUID, rawReason string) (dbgen.Workspace, error) {
	if !p.platformOperator() {
		return dbgen.Workspace{}, ErrForbidden
	}
	reason := strings.TrimSpace(rawReason)
	if reason == "" || utf8.RuneCountInString(reason) > maxSuspendReasonLen {
		return dbgen.Workspace{}, validationError(FieldError{Field: "reason", Message: fmt.Sprintf("Say why, in up to %d characters.", maxSuspendReasonLen)})
	}
	ws, err := s.q.SuspendWorkspace(ctx, dbgen.SuspendWorkspaceParams{ID: id, Reason: reason, Now: s.now()})
	if notFound(err) {
		return ws, ErrNotFound
	} else if err != nil {
		return ws, fmt.Errorf("service: suspend workspace: %w", err)
	}
	s.hot.suspended.clear()
	s.audit(instanceScope(ctx), meta, auditEntry{Actor: p.Actor, Action: "workspace.suspended", TargetType: "workspace", TargetID: id.String(),
		Details: map[string]any{"slug": ws.Slug}})
	return ws, nil
}

// UnsuspendWorkspace lifts a suspension.
func (s *Service) UnsuspendWorkspace(ctx context.Context, meta RequestMeta, p *AdminPrincipal, id uuid.UUID) (dbgen.Workspace, error) {
	if !p.platformOperator() {
		return dbgen.Workspace{}, ErrForbidden
	}
	ws, err := s.q.UnsuspendWorkspace(ctx, dbgen.UnsuspendWorkspaceParams{ID: id, Now: s.now()})
	if notFound(err) {
		return ws, ErrNotFound
	} else if err != nil {
		return ws, fmt.Errorf("service: unsuspend workspace: %w", err)
	}
	s.hot.suspended.clear()
	s.audit(instanceScope(ctx), meta, auditEntry{Actor: p.Actor, Action: "workspace.unsuspended", TargetType: "workspace", TargetID: id.String(),
		Details: map[string]any{"slug": ws.Slug}})
	return ws, nil
}

// DeleteWorkspace deletes a workspace and everything in it: every project
// (both environments) with its users, apps, keys and sessions. Sessions are
// revoked first, so SDKs in strict mode hear about it. Only the deployment's
// owners may, and confirm must be the workspace's slug.
func (s *Service) DeleteWorkspace(ctx context.Context, meta RequestMeta, p *AdminPrincipal, id uuid.UUID, confirm string) error {
	if !p.platformOperator() {
		return ErrForbidden
	}
	if p.apiKey || p.role != adminRoleOwner {
		return errPlatformOwner
	}
	var (
		ws       dbgen.Workspace
		projects int
	)
	revoked := map[uuid.UUID][]uuid.UUID{}
	now := s.now()
	err := s.inTx(ctx, func(t *txScope) error {
		var err error
		ws, err = t.q.LockWorkspace(ctx, id)
		if notFound(err) {
			return ErrNotFound
		} else if err != nil {
			return fmt.Errorf("service: load workspace: %w", err)
		}
		if confirm != ws.Slug {
			return errConfirmSlug
		}
		all, err := t.q.ListWorkspaceProjects(ctx, &id)
		if err != nil {
			return fmt.Errorf("service: list projects: %w", err)
		}
		for _, proj := range all {
			pid := proj.ID
			rows, err := t.q.RevokeAllSessions(ctx, dbgen.RevokeAllSessionsParams{ProjectID: &pid, Now: &now, Reason: strPtr(ReasonAdmin)})
			if err != nil {
				return fmt.Errorf("service: revoke project sessions: %w", err)
			}
			for _, r := range rows {
				revoked[pid] = append(revoked[pid], r.ID)
			}
		}
		// Production environments take their development twins with them.
		for _, proj := range all {
			if proj.ProductionID != nil {
				continue
			}
			if _, err := t.q.DeleteProject(ctx, proj.ID); err != nil {
				return fmt.Errorf("service: delete project: %w", err)
			}
			projects++
		}
		if _, err := t.q.DeleteWorkspace(ctx, id); err != nil {
			return fmt.Errorf("service: delete workspace: %w", err)
		}
		t.onCommit(func(ctx context.Context) {
			for pid, ids := range revoked {
				s.publishSessionRevocations(ctx, pid, ids, ReasonAdmin)
			}
		})
		return nil
	})
	if err != nil {
		return err
	}
	s.hot.quota.clear()
	s.hot.suspended.clear()
	count := 0
	for _, ids := range revoked {
		count += len(ids)
	}
	s.audit(instanceScope(ctx), meta, auditEntry{Actor: p.Actor, Action: "workspace.deleted", TargetType: "workspace", TargetID: id.String(),
		Details: map[string]any{"slug": ws.Slug, "projects": projects, "sessions_revoked": count}})
	return nil
}

// --- accounts --------------------------------------------------------------

// PlatformAccount is a dashboard account with its workspaces.
type PlatformAccount struct {
	Account    dbgen.PlatformSearchAccountsRow
	Workspaces []dbgen.PlatformAccountWorkspacesRow
}

// likePrefix escapes LIKE's wildcards so a search matches literally.
func likePrefix(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// PlatformSearchAccounts finds dashboard accounts (users of the default
// project) whose email starts with query, with their workspaces and roles.
func (s *Service) PlatformSearchAccounts(ctx context.Context, p *AdminPrincipal, query string) ([]PlatformAccount, error) {
	if !p.platformOperator() {
		return nil, ErrForbidden
	}
	q := strings.TrimSpace(query)
	if len(q) > maxPlatformQueryLen {
		return nil, validationError(FieldError{Field: "q", Message: fmt.Sprintf("Search for up to %d characters.", maxPlatformQueryLen)})
	}
	rows, err := s.q.PlatformSearchAccounts(ctx, dbgen.PlatformSearchAccountsParams{ProjectID: DefaultProjectID, Prefix: likePrefix(q)})
	if err != nil {
		return nil, fmt.Errorf("service: search accounts: %w", err)
	}
	out := make([]PlatformAccount, len(rows))
	ids := make([]uuid.UUID, len(rows))
	index := map[uuid.UUID]int{}
	for i, r := range rows {
		out[i] = PlatformAccount{Account: r, Workspaces: []dbgen.PlatformAccountWorkspacesRow{}}
		ids[i] = r.ID
		index[r.ID] = i
	}
	if len(ids) == 0 {
		return out, nil
	}
	memberships, err := s.q.PlatformAccountWorkspaces(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("service: load account workspaces: %w", err)
	}
	for _, m := range memberships {
		if i, ok := index[m.UserID]; ok {
			out[i].Workspaces = append(out[i].Workspaces, m)
		}
	}
	return out, nil
}
