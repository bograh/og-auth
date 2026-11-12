package service

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/google/uuid"

	"github.com/og-auth/og-auth/server/internal/db/dbgen"
	"github.com/og-auth/og-auth/server/internal/tenant"
)

// DefaultProjectID is the project that existing data moved into, and the
// home of dashboard operators and the dashboard app. Fixed by migration
// 00012.
var DefaultProjectID = tenant.Default

// Projects (multi-project tenancy) isolate user pools inside one
// deployment. Every request runs in exactly one project:
//
//   - public flows take it from the app they name, or from the session;
//   - API keys belong to one project;
//   - operators pick one with the Og-Auth-Project header (default project
//     when absent).
//
// The project travels in the context. Code that needs it calls projectOf,
// which fails closed when it is missing, so a forgotten WithProject is a
// loud error rather than a silent write into the wrong project.

// WithProject returns ctx scoped to a project.
func WithProject(ctx context.Context, id uuid.UUID) context.Context { return tenant.With(ctx, id) }

// ProjectFrom returns the project ctx is scoped to, if any.
func ProjectFrom(ctx context.Context) (uuid.UUID, bool) { return tenant.From(ctx) }

// instanceScope drops the project from ctx, for instance-level audit
// entries (projects, signing keys, operators).
func instanceScope(ctx context.Context) context.Context { return WithProject(ctx, uuid.Nil) }

// errNoProject means code ran without a project scope: a bug, never a
// client error.
var errNoProject = fmt.Errorf("service: no project in context")

// projectOf returns the context's project or errNoProject.
func projectOf(ctx context.Context) (uuid.UUID, error) {
	if id, ok := ProjectFrom(ctx); ok {
		return id, nil
	}
	return uuid.Nil, errNoProject
}

// mustProject is projectOf for call sites whose context was scoped by the
// caller (handlers behind the admin middleware, flows that loaded an app).
// It returns uuid.Nil when unscoped, which matches no rows.
func mustProject(ctx context.Context) uuid.UUID {
	id, _ := ProjectFrom(ctx)
	return id
}

const (
	// ScopeProjectsManage lets a default-project API key create, update and
	// delete projects, and act inside any project with its other scopes.
	ScopeProjectsManage = "projects:manage"
	// ProjectHeader selects the project for operators and for API keys
	// holding projects:manage.
	ProjectHeader = "Og-Auth-Project"
)

var (
	projectSlugRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

	errProjectNotFound = newError(http.StatusNotFound, "project_not_found", "No project has that ID or slug.")
	errProjectAccess   = newError(http.StatusForbidden, "project_forbidden", "You can't act in this project.")
)

// ResolveProject finds a project by ID or slug.
func (s *Service) ResolveProject(ctx context.Context, ref string) (dbgen.Project, error) {
	ref = strings.TrimSpace(ref)
	var (
		p   dbgen.Project
		err error
	)
	if id, perr := uuid.Parse(ref); perr == nil {
		p, err = s.q.GetProject(ctx, id)
	} else {
		p, err = s.q.GetProjectBySlug(ctx, strings.ToLower(ref))
	}
	if notFound(err) {
		return p, errProjectNotFound
	} else if err != nil {
		return p, fmt.Errorf("service: load project: %w", err)
	}
	return p, nil
}

// ScopeAdmin picks the project an admin request acts in. ref is the
// Og-Auth-Project header ("" when absent).
//
// Operators may act in any project. An API key acts in its own project; a
// key from the default project holding projects:manage may name any other.
func (s *Service) ScopeAdmin(ctx context.Context, p *AdminPrincipal, ref string) (context.Context, error) {
	home := DefaultProjectID
	if p.apiKey {
		home = p.project
	}
	if p.restricted && !p.mayEnter(home) {
		if len(p.projects) == 0 {
			return ctx, errProjectAccess
		}
		home = p.homeProject()
	}
	if ref == "" {
		if err := p.enterWorkspace(home); err != nil {
			return ctx, err
		}
		return WithProject(ctx, home), nil
	}
	proj, err := s.ResolveProject(ctx, ref)
	if err != nil {
		return ctx, err
	}
	if p.apiKey && proj.ID != home && (home != DefaultProjectID || !p.Can(ScopeProjectsManage)) {
		return ctx, errProjectAccess
	}
	if !p.mayEnter(proj.ID) {
		return ctx, errProjectAccess
	}
	if err := p.enterWorkspace(proj.ID); err != nil {
		return ctx, err
	}
	return WithProject(ctx, proj.ID), nil
}

// CanManageProjects reports whether the caller may create and delete
// projects and read deployment-level audit events.
func (p *AdminPrincipal) CanManageProjects() bool { return p.canManageProjects() }

// CurrentProject returns the project ctx is scoped to.
func (s *Service) CurrentProject(ctx context.Context) (dbgen.Project, error) {
	id, err := projectOf(ctx)
	if err != nil {
		return dbgen.Project{}, err
	}
	p, err := s.q.GetProject(ctx, id)
	if err != nil {
		return p, fmt.Errorf("service: load project: %w", err)
	}
	return p, nil
}

// canManageProjects: owners and admins, or a projects:manage key from the
// default project.
func (p *AdminPrincipal) canManageProjects() bool {
	if p.apiKey {
		return p.project == DefaultProjectID && p.Can(ScopeProjectsManage)
	}
	if p.restricted {
		return false
	}
	return p.role == adminRoleOwner || p.role == "admin"
}

// ProjectInput creates or updates a project.
type ProjectInput struct {
	Slug string
	Name *string
}

// AdminListProjects lists every project.
func (s *Service) AdminListProjects(ctx context.Context, p *AdminPrincipal) ([]dbgen.Project, error) {
	if p.apiKey && !p.canManageProjects() {
		// A project-bound key sees only its own project.
		proj, err := s.q.GetProject(ctx, p.project)
		if err != nil {
			return nil, fmt.Errorf("service: load project: %w", err)
		}
		return []dbgen.Project{proj}, nil
	}
	out, err := s.q.ListProjects(ctx)
	if err != nil {
		return nil, fmt.Errorf("service: list projects: %w", err)
	}
	return slices.DeleteFunc(out, func(proj dbgen.Project) bool { return !p.mayEnter(proj.ID) }), nil
}

// AdminCreateProject creates an empty project. Without a slug, a unique
// one is made from the name.
func (s *Service) AdminCreateProject(ctx context.Context, meta RequestMeta, p *AdminPrincipal, in ProjectInput) (dbgen.Project, error) {
	if p.workspaces != nil {
		// A workspace member adds a project (both environments) to the
		// current workspace; its slugs are always made from the name.
		name := ""
		if in.Name != nil {
			name = strings.TrimSpace(*in.Name)
		}
		if name == "" || len(name) > 200 {
			return dbgen.Project{}, validationError(FieldError{Field: "name", Message: "Enter a name of up to 200 characters."})
		}
		return s.createWorkspaceProject(ctx, meta, p, name)
	}
	if !p.canManageProjects() {
		return dbgen.Project{}, ErrForbidden
	}
	slug := strings.ToLower(strings.TrimSpace(in.Slug))
	name := ""
	if in.Name != nil {
		name = strings.TrimSpace(*in.Name)
	}
	var fields []FieldError
	if slug != "" && !projectSlugRE.MatchString(slug) {
		fields = append(fields, FieldError{Field: "slug", Message: "Use 1–63 lowercase letters, digits and hyphens, starting with a letter or digit."})
	}
	if name == "" || len(name) > 200 {
		fields = append(fields, FieldError{Field: "name", Message: "Enter a name of up to 200 characters."})
	}
	if len(fields) > 0 {
		return dbgen.Project{}, validationError(fields...)
	}
	id, err := uuid.NewV7()
	if err != nil {
		return dbgen.Project{}, fmt.Errorf("service: project id: %w", err)
	}
	generated := slug == ""
	var proj dbgen.Project
	for range slugAttempts {
		err = s.inTx(ctx, func(t *txScope) error {
			if generated {
				base := slugify(name, "project")
				if err := t.q.LockSlug(ctx, dbgen.LockSlugParams{Scope: "project", Base: base}); err != nil {
					return err
				}
				taken, err := t.q.ProjectSlugsLike(ctx, base)
				if err != nil {
					return err
				}
				slug = freeSlug(base, taken)
			}
			var err error
			proj, err = t.q.CreateProject(ctx, dbgen.CreateProjectParams{ID: id, Slug: slug, Name: name, Now: s.now()})
			return err
		})
		if !generated || !isUniqueViolation(err) {
			break
		}
	}
	if isUniqueViolation(err) {
		return proj, validationError(FieldError{Field: "slug", Message: "Another project uses this slug."})
	} else if err != nil {
		return proj, fmt.Errorf("service: create project: %w", err)
	}
	slug = proj.Slug
	s.audit(instanceScope(ctx), meta, auditEntry{Actor: p.Actor, Action: "project.created", TargetType: "project", TargetID: id.String(),
		Details: map[string]any{"slug": slug}})
	return proj, nil
}

// AdminUpdateProject renames a project. Slugs are permanent: they appear in
// configuration and client code.
func (s *Service) AdminUpdateProject(ctx context.Context, meta RequestMeta, p *AdminPrincipal, id uuid.UUID, in ProjectInput) (dbgen.Project, error) {
	if !p.canManageProjects() && p.workspaces == nil {
		return dbgen.Project{}, ErrForbidden
	}
	if in.Name != nil {
		if n := strings.TrimSpace(*in.Name); n == "" || len(n) > 200 {
			return dbgen.Project{}, validationError(FieldError{Field: "name", Message: "Enter a name of up to 200 characters."})
		}
		trimmed := strings.TrimSpace(*in.Name)
		in.Name = &trimmed
	}
	if p.workspaces != nil {
		return s.renameWorkspaceProject(ctx, meta, p, id, in.Name)
	}
	proj, err := s.q.UpdateProject(ctx, dbgen.UpdateProjectParams{ID: id, Name: in.Name, Now: s.now()})
	if notFound(err) {
		return proj, errProjectNotFound
	} else if err != nil {
		return proj, fmt.Errorf("service: update project: %w", err)
	}
	s.audit(instanceScope(ctx), meta, auditEntry{Actor: p.Actor, Action: "project.updated", TargetType: "project", TargetID: id.String()})
	return proj, nil
}

// AdminDeleteProject deletes a project and everything in it: users, apps,
// sessions, keys, webhooks. Live access tokens stop working at once, because
// their sessions are gone. The default project cannot be deleted.
func (s *Service) AdminDeleteProject(ctx context.Context, meta RequestMeta, p *AdminPrincipal, id uuid.UUID) error {
	var workspace *uuid.UUID
	if p.workspaces != nil {
		// Workspace projects go as a whole, from their production
		// environment, and a workspace keeps at least one.
		prod, err := s.workspaceProject(ctx, p, id)
		if err != nil {
			return err
		}
		if prod.ID != id {
			return newError(http.StatusConflict, "development_environment", "A development environment goes with its project. Delete the project instead.")
		}
		workspace = prod.WorkspaceID
	} else if !p.canManageProjects() {
		return ErrForbidden
	}
	if id == DefaultProjectID {
		return newError(http.StatusConflict, "default_project", "The default project holds the operators and cannot be deleted.")
	}
	revoked := map[uuid.UUID][]uuid.UUID{}
	now := s.now()
	err := s.inTx(ctx, func(t *txScope) error {
		if workspace != nil {
			if _, err := t.q.LockWorkspace(ctx, *workspace); err != nil {
				return err
			}
			if n, err := t.q.CountWorkspaceProjects(ctx, workspace); err != nil {
				return err
			} else if n <= 1 {
				return errLastProject
			}
		}
		// Revoke first so strict-mode SDKs hear about it; the cascade then
		// removes the rows (a development twin goes with its project).
		ids, err := pairIDs(ctx, t.q, id)
		if err != nil {
			return err
		}
		for _, pid := range ids {
			rows, err := t.q.RevokeAllSessions(ctx, dbgen.RevokeAllSessionsParams{ProjectID: &pid, Now: &now, Reason: strPtr(ReasonAdmin)})
			if err != nil {
				return fmt.Errorf("service: revoke project sessions: %w", err)
			}
			for _, r := range rows {
				revoked[pid] = append(revoked[pid], r.ID)
			}
		}
		n, err := t.q.DeleteProject(ctx, id)
		if err != nil {
			return fmt.Errorf("service: delete project: %w", err)
		}
		if n == 0 {
			return errProjectNotFound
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
	count := 0
	for _, ids := range revoked {
		count += len(ids)
	}
	s.hot.quota.clear()
	// A workspace's project leaves its record in the workspace's audit log
	// (its other projects); the deployment's go to the instance log.
	auditCtx := instanceScope(ctx)
	if workspace != nil {
		auditCtx = ctx
	}
	s.audit(auditCtx, meta, auditEntry{Actor: p.Actor, Action: "project.deleted", TargetType: "project", TargetID: id.String(),
		Details: map[string]any{"sessions_revoked": count}})
	return nil
}
