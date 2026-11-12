package httpapi

import (
	"net/http"

	"github.com/og-auth/og-auth/server/internal/api"
	"github.com/og-auth/og-auth/server/internal/db/dbgen"
	"github.com/og-auth/og-auth/server/internal/service"
)

func toProject(p dbgen.Project) api.Project {
	return api.Project{Id: p.ID, Slug: p.Slug, Name: p.Name, CreatedAt: p.CreatedAt, UpdatedAt: p.UpdatedAt,
		WorkspaceId: p.WorkspaceID, Environment: api.ProjectEnvironment(p.Environment), ProductionId: p.ProductionID}
}

// adminAny returns the Admin API caller without requiring a scope; project
// endpoints authorize on role instead.
func (s *Server) adminAny(w http.ResponseWriter, r *http.Request) (*service.AdminPrincipal, bool) {
	c := callerOf(r)
	switch {
	case c == nil || (c.err == nil && c.admin == nil):
		s.fail(w, r, service.ErrUnauthenticated)
		return nil, false
	case c.err != nil:
		s.fail(w, r, c.err)
		return nil, false
	}
	return c.admin, true
}

// AdminListProjects handles GET /v1/admin/projects.
func (s *Server) AdminListProjects(w http.ResponseWriter, r *http.Request) {
	a, ok := s.adminAny(w, r)
	if !ok {
		return
	}
	projects, err := s.deps.Service.AdminListProjects(r.Context(), a)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := api.ProjectList{Data: make([]api.Project, len(projects))}
	for i, p := range projects {
		out.Data[i] = toProject(p)
	}
	writeJSON(w, http.StatusOK, out)
}

// AdminCreateProject handles POST /v1/admin/projects.
func (s *Server) AdminCreateProject(w http.ResponseWriter, r *http.Request) {
	a, ok := s.adminAny(w, r)
	if !ok {
		return
	}
	var req api.ProjectInput
	if !s.decode(w, r, &req) {
		return
	}
	p, err := s.deps.Service.AdminCreateProject(r.Context(), s.meta(r), a, service.ProjectInput{Slug: optStr(req.Slug), Name: &req.Name})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, toProject(p))
}

// AdminUpdateProject handles PATCH /v1/admin/projects/{project_id}.
func (s *Server) AdminUpdateProject(w http.ResponseWriter, r *http.Request, id api.ProjectId) {
	a, ok := s.adminAny(w, r)
	if !ok {
		return
	}
	var req api.ProjectUpdate
	if !s.decode(w, r, &req) {
		return
	}
	p, err := s.deps.Service.AdminUpdateProject(r.Context(), s.meta(r), a, id, service.ProjectInput{Name: req.Name})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toProject(p))
}

// AdminDeleteProject handles DELETE /v1/admin/projects/{project_id}.
func (s *Server) AdminDeleteProject(w http.ResponseWriter, r *http.Request, id api.ProjectId) {
	a, ok := s.adminAny(w, r)
	if !ok {
		return
	}
	if err := s.deps.Service.AdminDeleteProject(r.Context(), s.meta(r), a, id); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
