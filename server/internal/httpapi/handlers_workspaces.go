package httpapi

import (
	"net/http"

	"github.com/og-auth/og-auth/server/internal/api"
	"github.com/og-auth/og-auth/server/internal/db/dbgen"
	"github.com/og-auth/og-auth/server/internal/service"
)

func toWorkspace(w dbgen.Workspace) api.Workspace {
	return api.Workspace{Id: w.ID, Slug: w.Slug, Name: w.Name, Plan: api.WorkspacePlan(w.Plan), CreatedAt: w.CreatedAt, SuspendedAt: w.SuspendedAt}
}

func toMyWorkspace(w service.MyWorkspace) api.MyWorkspace {
	return api.MyWorkspace{Id: w.ID, Slug: w.Slug, Name: w.Name, Plan: api.MyWorkspacePlan(w.Plan), Role: api.WorkspaceRole(w.Role), CreatedAt: w.CreatedAt,
		SuspendedAt: w.SuspendedAt}
}

// GetPlatform handles GET /v1/platform.
func (s *Server) GetPlatform(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, api.Platform{SelfServe: s.deps.Service.SelfServe()})
}

// ListMyWorkspaces handles GET /v1/me/workspaces.
func (s *Server) ListMyWorkspaces(w http.ResponseWriter, r *http.Request) {
	p, ok := s.user(w, r)
	if !ok {
		return
	}
	rows, err := s.deps.Service.ListMyWorkspaces(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := api.MyWorkspaceList{Data: make([]api.MyWorkspace, len(rows))}
	for i, row := range rows {
		out.Data[i] = toMyWorkspace(row)
	}
	writeJSON(w, http.StatusOK, out)
}

// CreateMyWorkspace handles POST /v1/me/workspaces.
func (s *Server) CreateMyWorkspace(w http.ResponseWriter, r *http.Request) {
	p, ok := s.user(w, r)
	if !ok {
		return
	}
	var in api.WorkspaceInput
	if !s.decode(w, r, &in) {
		return
	}
	ws, err := s.deps.Service.CreateWorkspace(r.Context(), s.meta(r), p, in.Name)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, toMyWorkspace(ws))
}

// AcceptWorkspaceInvite handles POST /v1/me/workspace-invites/accept.
func (s *Server) AcceptWorkspaceInvite(w http.ResponseWriter, r *http.Request) {
	p, ok := s.user(w, r)
	if !ok {
		return
	}
	var in api.TokenRequest
	if !s.decode(w, r, &in) {
		return
	}
	ws, err := s.deps.Service.AcceptWorkspaceInvite(r.Context(), s.meta(r), p, in.Token)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toMyWorkspace(ws))
}

// AdminGetWorkspace handles GET /v1/admin/workspace.
func (s *Server) AdminGetWorkspace(w http.ResponseWriter, r *http.Request) {
	a, ok := s.adminAny(w, r)
	if !ok {
		return
	}
	u, err := s.deps.Service.CurrentWorkspace(r.Context(), a)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := api.WorkspaceUsage{Workspace: toWorkspace(u.Workspace), Role: api.WorkspaceRole(u.Role),
		Plan: api.PlanLimits{Name: u.Plan.Name, Projects: u.Plan.Projects, Members: u.Plan.Members,
			MonthlyActiveUsers: u.Plan.MonthlyActiveUsers, DevelopmentUsers: u.Plan.DevelopmentUsers}}
	out.Usage.Projects, out.Usage.Members, out.Usage.MonthlyActiveUsers = u.Projects, u.Members, u.MonthlyActiveUsers
	out.Billing = api.BillingStatus{Enabled: u.Billing.Enabled, Status: u.Billing.Status, CurrentPeriodEnd: u.Billing.CurrentPeriodEnd,
		CancelAtPeriodEnd: u.Billing.CancelAtPeriodEnd, CanUpgrade: u.Billing.CanUpgrade, CanManage: u.Billing.CanManage}
	out.Usage.ByProject = make([]api.ProjectUsage, 0, len(u.ByProject))
	for id, n := range u.ByProject {
		out.Usage.ByProject = append(out.Usage.ByProject, api.ProjectUsage{MonthlyActiveUsers: n, ProjectId: id})
	}
	writeJSON(w, http.StatusOK, out)
}

// AdminRenameWorkspace handles PATCH /v1/admin/workspace.
func (s *Server) AdminRenameWorkspace(w http.ResponseWriter, r *http.Request) {
	a, ok := s.adminAny(w, r)
	if !ok {
		return
	}
	var in api.WorkspaceInput
	if !s.decode(w, r, &in) {
		return
	}
	ws, err := s.deps.Service.RenameWorkspace(r.Context(), s.meta(r), a, in.Name)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toWorkspace(ws))
}

// AdminListWorkspaceMembers handles GET /v1/admin/workspace/members.
func (s *Server) AdminListWorkspaceMembers(w http.ResponseWriter, r *http.Request) {
	a, ok := s.adminAny(w, r)
	if !ok {
		return
	}
	members, invites, err := s.deps.Service.WorkspaceMembers(r.Context(), a)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := api.WorkspaceMemberList{Data: make([]api.WorkspaceMember, len(members)), Invites: make([]api.WorkspaceInvite, len(invites))}
	for i, m := range members {
		out.Data[i] = api.WorkspaceMember{UserId: m.UserID, Email: m.Email, DisplayName: m.DisplayName, Role: api.WorkspaceRole(m.Role), JoinedAt: m.CreatedAt}
	}
	for i, inv := range invites {
		out.Invites[i] = api.WorkspaceInvite{Id: inv.ID, Email: inv.Email, Role: api.WorkspaceInviteRole(inv.Role), CreatedAt: inv.CreatedAt, ExpiresAt: inv.ExpiresAt}
	}
	writeJSON(w, http.StatusOK, out)
}

// AdminInviteToWorkspace handles POST /v1/admin/workspace/invites.
func (s *Server) AdminInviteToWorkspace(w http.ResponseWriter, r *http.Request) {
	a, ok := s.adminAny(w, r)
	if !ok {
		return
	}
	var in api.WorkspaceInviteInput
	if !s.decode(w, r, &in) {
		return
	}
	inv, err := s.deps.Service.InviteToWorkspace(r.Context(), s.meta(r), a, in.Email, string(in.Role))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, api.WorkspaceInvite{Id: inv.ID, Email: inv.Email, Role: api.WorkspaceInviteRole(inv.Role), CreatedAt: inv.CreatedAt, ExpiresAt: inv.ExpiresAt})
}

// AdminRevokeWorkspaceInvite handles DELETE /v1/admin/workspace/invites/{invite_id}.
func (s *Server) AdminRevokeWorkspaceInvite(w http.ResponseWriter, r *http.Request, id api.InviteId) {
	a, ok := s.adminAny(w, r)
	if !ok {
		return
	}
	if err := s.deps.Service.RevokeWorkspaceInvite(r.Context(), s.meta(r), a, id); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// AdminSetWorkspaceMemberRole handles PATCH /v1/admin/workspace/members/{user_id}.
func (s *Server) AdminSetWorkspaceMemberRole(w http.ResponseWriter, r *http.Request, id api.UserId) {
	a, ok := s.adminAny(w, r)
	if !ok {
		return
	}
	var in api.WorkspaceRoleInput
	if !s.decode(w, r, &in) {
		return
	}
	if err := s.deps.Service.SetWorkspaceMemberRole(r.Context(), s.meta(r), a, id, string(in.Role)); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// AdminRemoveWorkspaceMember handles DELETE /v1/admin/workspace/members/{user_id}.
func (s *Server) AdminRemoveWorkspaceMember(w http.ResponseWriter, r *http.Request, id api.UserId) {
	a, ok := s.adminAny(w, r)
	if !ok {
		return
	}
	if err := s.deps.Service.RemoveWorkspaceMember(r.Context(), s.meta(r), a, id); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// AdminListWorkspaces handles GET /v1/admin/workspaces.
func (s *Server) AdminListWorkspaces(w http.ResponseWriter, r *http.Request, params api.AdminListWorkspacesParams) {
	a, ok := s.adminAny(w, r)
	if !ok {
		return
	}
	f := service.WorkspaceFilter{Suspended: params.Suspended}
	if params.Q != nil {
		f.Query = *params.Q
	}
	rows, err := s.deps.Service.AdminListWorkspaces(r.Context(), a, f)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := api.WorkspaceSummaryList{Data: make([]api.WorkspaceSummary, len(rows))}
	for i, ws := range rows {
		out.Data[i] = api.WorkspaceSummary{Id: ws.ID, Slug: ws.Slug, Name: ws.Name, Plan: api.WorkspaceSummaryPlan(ws.Plan), CreatedAt: ws.CreatedAt,
			Members: int(ws.Members), Projects: int(ws.Projects), SuspendedAt: ws.SuspendedAt}
	}
	writeJSON(w, http.StatusOK, out)
}

// AdminSetWorkspacePlan handles PATCH /v1/admin/workspaces/{workspace_id}.
func (s *Server) AdminSetWorkspacePlan(w http.ResponseWriter, r *http.Request, id api.WorkspaceId) {
	a, ok := s.adminAny(w, r)
	if !ok {
		return
	}
	var in api.WorkspacePlanInput
	if !s.decode(w, r, &in) {
		return
	}
	ws, err := s.deps.Service.AdminSetWorkspacePlan(r.Context(), s.meta(r), a, id, string(in.Plan))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toWorkspace(ws))
}
