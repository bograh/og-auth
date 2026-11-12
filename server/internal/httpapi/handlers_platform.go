package httpapi

import (
	"net/http"

	openapi_types "github.com/oapi-codegen/runtime/types"

	"github.com/og-auth/og-auth/server/internal/api"
	"github.com/og-auth/og-auth/server/internal/db/dbgen"
)

// The platform console (hosted mode). The service checks who may use it.

// AdminPlatformOverview handles GET /v1/admin/platform/overview.
func (s *Server) AdminPlatformOverview(w http.ResponseWriter, r *http.Request) {
	a, ok := s.adminAny(w, r)
	if !ok {
		return
	}
	o, err := s.deps.Service.PlatformOverview(r.Context(), a)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := api.PlatformOverview{Workspaces: o.Workspaces, Suspended: o.Suspended, Accounts: o.Accounts, MonthlyActiveUsers: o.MonthlyActiveUsers,
		NewWorkspaces: make([]api.PlatformDayCount, len(o.NewWorkspaces)), TopWorkspaces: make([]api.PlatformTopWorkspace, len(o.Top))}
	out.ByPlan.Free, out.ByPlan.Pro, out.ByPlan.Enterprise = o.ByPlan["free"], o.ByPlan["pro"], o.ByPlan["enterprise"]
	for i, d := range o.NewWorkspaces {
		out.NewWorkspaces[i] = api.PlatformDayCount{Day: openapi_types.Date{Time: d.Day}, Count: d.Count}
	}
	for i, t := range o.Top {
		out.TopWorkspaces[i] = api.PlatformTopWorkspace{Id: t.ID, Slug: t.Slug, Name: t.Name, Plan: api.PlatformTopWorkspacePlan(t.Plan),
			SuspendedAt: t.SuspendedAt, MonthlyActiveUsers: int(t.MonthlyActiveUsers)}
	}
	writeJSON(w, http.StatusOK, out)
}

func toPlatformEnvironment(p dbgen.Project, users int) api.PlatformEnvironment {
	return api.PlatformEnvironment{Id: p.ID, Slug: p.Slug, Users: users}
}

// AdminPlatformGetWorkspace handles GET /v1/admin/workspaces/{workspace_id}.
func (s *Server) AdminPlatformGetWorkspace(w http.ResponseWriter, r *http.Request, id api.WorkspaceId) {
	a, ok := s.adminAny(w, r)
	if !ok {
		return
	}
	d, err := s.deps.Service.PlatformGetWorkspace(r.Context(), a, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	ws := d.Workspace
	out := api.PlatformWorkspaceDetail{
		Plan: api.PlanLimits{Name: d.Plan.Name, Projects: d.Plan.Projects, Members: d.Plan.Members,
			MonthlyActiveUsers: d.Plan.MonthlyActiveUsers, DevelopmentUsers: d.Plan.DevelopmentUsers},
		Members:  make([]api.WorkspaceMember, len(d.Members)),
		Invites:  make([]api.WorkspaceInvite, len(d.Invites)),
		Projects: make([]api.PlatformProject, len(d.Projects)),
	}
	out.Workspace.Id, out.Workspace.Slug, out.Workspace.Name, out.Workspace.CreatedAt = ws.ID, ws.Slug, ws.Name, ws.CreatedAt
	out.Workspace.Plan = api.PlatformWorkspaceDetailWorkspacePlan(ws.Plan)
	out.Workspace.SuspendedAt, out.Workspace.SuspendedReason = ws.SuspendedAt, ws.SuspendedReason
	out.Usage.Projects, out.Usage.Members, out.Usage.MonthlyActiveUsers = len(d.Projects), len(d.Members)+len(d.Invites), d.MonthlyActiveUsers
	for i, m := range d.Members {
		out.Members[i] = api.WorkspaceMember{UserId: m.UserID, Email: m.Email, DisplayName: m.DisplayName, Role: api.WorkspaceRole(m.Role), JoinedAt: m.CreatedAt}
	}
	for i, inv := range d.Invites {
		out.Invites[i] = api.WorkspaceInvite{Id: inv.ID, Email: inv.Email, Role: api.WorkspaceInviteRole(inv.Role), CreatedAt: inv.CreatedAt, ExpiresAt: inv.ExpiresAt}
	}
	for i, p := range d.Projects {
		out.Projects[i] = api.PlatformProject{Id: p.Production.ID, Name: p.Production.Name, CreatedAt: p.Production.CreatedAt,
			Production: toPlatformEnvironment(p.Production, p.ProductionUsers), MonthlyActiveUsers: p.MonthlyActiveUsers}
		if p.Development != nil {
			dev := toPlatformEnvironment(*p.Development, p.DevelopmentUsers)
			out.Projects[i].Development = &dev
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// AdminPlatformSuspendWorkspace handles POST /v1/admin/workspaces/{workspace_id}/suspend.
func (s *Server) AdminPlatformSuspendWorkspace(w http.ResponseWriter, r *http.Request, id api.WorkspaceId) {
	a, ok := s.adminAny(w, r)
	if !ok {
		return
	}
	var in api.PlatformSuspendInput
	if !s.decode(w, r, &in) {
		return
	}
	ws, err := s.deps.Service.SuspendWorkspace(r.Context(), s.meta(r), a, id, in.Reason)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toWorkspace(ws))
}

// AdminPlatformUnsuspendWorkspace handles POST /v1/admin/workspaces/{workspace_id}/unsuspend.
func (s *Server) AdminPlatformUnsuspendWorkspace(w http.ResponseWriter, r *http.Request, id api.WorkspaceId) {
	a, ok := s.adminAny(w, r)
	if !ok {
		return
	}
	ws, err := s.deps.Service.UnsuspendWorkspace(r.Context(), s.meta(r), a, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toWorkspace(ws))
}

// AdminPlatformDeleteWorkspace handles DELETE /v1/admin/workspaces/{workspace_id}.
func (s *Server) AdminPlatformDeleteWorkspace(w http.ResponseWriter, r *http.Request, id api.WorkspaceId, params api.AdminPlatformDeleteWorkspaceParams) {
	a, ok := s.adminAny(w, r)
	if !ok {
		return
	}
	if err := s.deps.Service.DeleteWorkspace(r.Context(), s.meta(r), a, id, params.Confirm); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// AdminPlatformSearchAccounts handles GET /v1/admin/platform/accounts.
func (s *Server) AdminPlatformSearchAccounts(w http.ResponseWriter, r *http.Request, params api.AdminPlatformSearchAccountsParams) {
	a, ok := s.adminAny(w, r)
	if !ok {
		return
	}
	q := ""
	if params.Q != nil {
		q = *params.Q
	}
	rows, err := s.deps.Service.PlatformSearchAccounts(r.Context(), a, q)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := api.PlatformAccountList{Data: make([]api.PlatformAccount, len(rows))}
	for i, row := range rows {
		acct := row.Account
		restricted := acct.OperatorRestricted && acct.AdminRole != nil
		out.Data[i] = api.PlatformAccount{Id: acct.ID, Email: acct.Email, DisplayName: acct.DisplayName, Status: acct.Status,
			EmailVerified: acct.EmailVerifiedAt != nil, CreatedAt: acct.CreatedAt, OperatorRole: acct.AdminRole, OperatorRestricted: &restricted,
			Workspaces: make([]api.PlatformAccountWorkspace, len(row.Workspaces))}
		for j, m := range row.Workspaces {
			out.Data[i].Workspaces[j] = api.PlatformAccountWorkspace{Id: m.ID, Slug: m.Slug, Name: m.Name, Plan: api.PlatformAccountWorkspacePlan(m.Plan),
				Role: api.WorkspaceRole(m.Role), SuspendedAt: m.SuspendedAt}
		}
	}
	writeJSON(w, http.StatusOK, out)
}
