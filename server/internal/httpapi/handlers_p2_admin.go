package httpapi

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/og-auth/og-auth/server/internal/api"
	"github.com/og-auth/og-auth/server/internal/db/dbgen"
	ogmail "github.com/og-auth/og-auth/server/internal/mail"
	"github.com/og-auth/og-auth/server/internal/service"
)

func (s *Server) adminUser(w http.ResponseWriter, r *http.Request, detail *service.UserDetail, err error) {
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toAdminUser(detail))
}

// AdminWhoAmI handles GET /v1/admin/me.
func (s *Server) AdminWhoAmI(w http.ResponseWriter, r *http.Request) {
	a, ok := s.adminAny(w, r)
	if !ok {
		return
	}
	out := api.AdminIdentity{ActorType: api.AdminIdentityActorType(a.Actor.Type), ActorId: a.Actor.ID, Scopes: a.Scopes()}
	if role := a.Role(); role != "" {
		out.Role = &role
	}
	manage := a.CanManageProjects()
	out.CanManageProjects = &manage
	if p, err := s.deps.Service.CurrentProject(r.Context()); err == nil {
		proj := toProject(p)
		out.Project = &proj
	}
	ws, err := s.deps.Service.MyCurrentWorkspace(r.Context(), a)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if ws != nil {
		mine := toMyWorkspace(*ws)
		out.Workspace = &mine
	}
	writeJSON(w, http.StatusOK, out)
}

// AdminDisableUser handles POST /v1/admin/users/{user_id}/disable.
func (s *Server) AdminDisableUser(w http.ResponseWriter, r *http.Request, id api.UserId) {
	a, ok := s.admin(w, r, service.ScopeUsersActions)
	if !ok {
		return
	}
	d, err := s.deps.Service.AdminDisableUser(r.Context(), s.meta(r), a.Actor, id)
	s.adminUser(w, r, d, err)
}

// AdminEnableUser handles POST /v1/admin/users/{user_id}/enable.
func (s *Server) AdminEnableUser(w http.ResponseWriter, r *http.Request, id api.UserId) {
	a, ok := s.admin(w, r, service.ScopeUsersActions)
	if !ok {
		return
	}
	d, err := s.deps.Service.AdminEnableUser(r.Context(), s.meta(r), a.Actor, id)
	s.adminUser(w, r, d, err)
}

// AdminResetMfa handles POST /v1/admin/users/{user_id}/reset-mfa.
func (s *Server) AdminResetMfa(w http.ResponseWriter, r *http.Request, id api.UserId) {
	a, ok := s.admin(w, r, service.ScopeUsersActions)
	if !ok {
		return
	}
	if err := s.deps.Service.AdminResetMFA(r.Context(), s.meta(r), a.Actor, id); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// AdminForcePasswordReset handles POST /v1/admin/users/{user_id}/force-reset.
func (s *Server) AdminForcePasswordReset(w http.ResponseWriter, r *http.Request, id api.UserId) {
	a, ok := s.admin(w, r, service.ScopeUsersActions)
	if !ok {
		return
	}
	var req struct {
		AppID uuid.UUID `json:"app_id"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	if err := s.deps.Service.AdminForcePasswordReset(r.Context(), s.meta(r), a.Actor, id, req.AppID); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// AdminImpersonateUser handles POST /v1/admin/users/{user_id}/impersonate.
func (s *Server) AdminImpersonateUser(w http.ResponseWriter, r *http.Request, id api.UserId) {
	a, ok := s.admin(w, r, service.ScopeUsersImpersonate)
	if !ok {
		return
	}
	var req struct {
		AppID       uuid.UUID `json:"app_id"`
		Reason      string    `json:"reason"`
		Minutes     int       `json:"minutes"`
		RedirectURI string    `json:"redirect_uri"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	res, err := s.deps.Service.AdminImpersonate(r.Context(), s.meta(r), a, id, req.AppID, req.Reason, time.Duration(req.Minutes)*time.Minute, req.RedirectURI)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := api.Impersonation{AccessToken: res.Tokens.AccessToken, RefreshToken: res.Tokens.RefreshToken,
		ExpiresIn: res.Tokens.ExpiresIn, SessionId: res.Tokens.SessionID, SessionExpiresAt: res.ExpiresAt}
	if res.HandoffURL != "" {
		out.HandoffUrl = &res.HandoffURL
	}
	writeJSON(w, http.StatusOK, out)
}

// RedeemSupportHandoff handles GET /v1/support/handoff.
func (s *Server) RedeemSupportHandoff(w http.ResponseWriter, r *http.Request, params api.RedeemSupportHandoffParams) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	res, err := s.deps.Service.RedeemSupportHandoff(r.Context(), s.meta(r), params.Token)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.setRefreshCookie(w, res.Tokens.RefreshToken, res.Tokens.RefreshExpiresAt)
	http.Redirect(w, r, res.RedirectURL, http.StatusSeeOther) //nolint:gosec // one of the app's registered redirect URIs, checked when the handoff was issued
}

// AdminExportUserData handles GET /v1/admin/users/{user_id}/export.
func (s *Server) AdminExportUserData(w http.ResponseWriter, r *http.Request, id api.UserId) {
	a, ok := s.admin(w, r, service.ScopeUsersExport)
	if !ok {
		return
	}
	data, err := s.deps.Service.ExportPersonalData(r.Context(), id, false)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.deps.Logger.InfoContext(r.Context(), "personal data exported", "actor", a.Actor.ID)
	writeJSON(w, http.StatusOK, data)
}

// AdminListUserRoles handles GET /v1/admin/users/{user_id}/roles.
func (s *Server) AdminListUserRoles(w http.ResponseWriter, r *http.Request, id api.UserId) {
	if _, ok := s.admin(w, r, service.ScopeRolesRead); !ok {
		return
	}
	roles, err := s.deps.Service.AdminListUserRoles(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := api.RoleList{Data: make([]api.Role, len(roles))}
	for i, role := range roles {
		out.Data[i] = api.Role{Id: role.ID, Key: role.Key, Name: role.Name, Description: role.Description, Permissions: []string{}}
	}
	writeJSON(w, http.StatusOK, out)
}

// AdminGrantUserRole handles POST /v1/admin/users/{user_id}/roles.
func (s *Server) AdminGrantUserRole(w http.ResponseWriter, r *http.Request, id api.UserId) {
	a, ok := s.admin(w, r, service.ScopeRolesWrite)
	if !ok {
		return
	}
	var req struct {
		Role string `json:"role"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	if err := s.deps.Service.AdminGrantRole(r.Context(), s.meta(r), a.Actor, id, req.Role); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// AdminRevokeUserRole handles DELETE /v1/admin/users/{user_id}/roles/{role_key}.
func (s *Server) AdminRevokeUserRole(w http.ResponseWriter, r *http.Request, id api.UserId, roleKey string) {
	a, ok := s.admin(w, r, service.ScopeRolesWrite)
	if !ok {
		return
	}
	if err := s.deps.Service.AdminRevokeRole(r.Context(), s.meta(r), a.Actor, id, roleKey); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// AdminImportUsers handles POST /v1/admin/users/import.
func (s *Server) AdminImportUsers(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w, r, service.ScopeUsersWrite)
	if !ok {
		return
	}
	// Imports can be large: allow 16 MiB here rather than the usual 1 MiB.
	r.Body = http.MaxBytesReader(w, r.Body, 16<<20)
	var req struct {
		Users []service.ImportUser `json:"users"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	res, err := s.deps.Service.AdminImportUsers(r.Context(), s.meta(r), a.Actor, req.Users)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// AdminExportUsers handles GET /v1/admin/users/export, streaming the result.
func (s *Server) AdminExportUsers(w http.ResponseWriter, r *http.Request, params api.AdminExportUsersParams) {
	a, ok := s.admin(w, r, service.ScopeUsersExport)
	if !ok {
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{}) // large exports outlast the usual write timeout
	asCSV := params.Format != nil && *params.Format == api.AdminExportUsersParamsFormatCsv
	if asCSV {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="users.csv"`)
	} else {
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.Header().Set("Content-Disposition", `attachment; filename="users.jsonl"`)
	}
	w.WriteHeader(http.StatusOK)
	cw := csv.NewWriter(w)
	enc := json.NewEncoder(w)
	if asCSV {
		_ = cw.Write([]string{"id", "email", "email_verified", "status", "display_name", "phone", "locale", "created_at", "deleted_at", "public_metadata"})
	}
	str := func(p *string) string {
		if p == nil {
			return ""
		}
		return csvSafe(*p)
	}
	_, err := s.deps.Service.AdminExportUsers(r.Context(), s.meta(r), a.Actor, func(u service.ExportUser) error {
		if !asCSV {
			return enc.Encode(u)
		}
		deleted := ""
		if u.DeletedAt != nil {
			deleted = u.DeletedAt.Format(time.RFC3339)
		}
		return cw.Write([]string{u.ID.String(), csvSafe(u.Email), strconv.FormatBool(u.EmailVerified), u.Status, str(u.DisplayName),
			str(u.Phone), str(u.Locale), u.CreatedAt.Format(time.RFC3339), deleted, csvSafe(string(u.PublicMetadata))})
	})
	cw.Flush()
	if err != nil {
		// Headers are gone; all we can do is stop and log.
		s.deps.Logger.ErrorContext(r.Context(), "user export interrupted", "err", err)
	}
}

// csvSafe neutralises spreadsheet formula injection: a cell starting with
// = + - @ (or a tab/CR) would be evaluated by Excel and similar tools.
func csvSafe(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}

// AdminBulkRevokeSessions handles POST /v1/admin/sessions/revoke.
func (s *Server) AdminBulkRevokeSessions(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w, r, service.ScopeSessionsWrite)
	if !ok {
		return
	}
	var req struct {
		AppID *uuid.UUID `json:"app_id"`
		OrgID *uuid.UUID `json:"org_id"`
		All   bool       `json:"all"`
		// Instance signs out every project (owners only).
		Instance bool `json:"instance"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	n, err := s.deps.Service.AdminBulkRevoke(r.Context(), s.meta(r), a, service.BulkRevokeInput{AppID: req.AppID, OrgID: req.OrgID, All: req.All, Instance: req.Instance})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, api.BulkRevokeResult{Revoked: n})
}

// AdminIntrospect handles POST /v1/admin/introspect (RFC 7662), accepting
// the standard form encoding as well as JSON.
func (s *Server) AdminIntrospect(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.admin(w, r, service.ScopeIntrospect); !ok {
		return
	}
	var token, hint string
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		if err := r.ParseForm(); err != nil {
			writeProblem(w, r, http.StatusBadRequest, "invalid_request", "The request body is not valid form data.")
			return
		}
		token, hint = r.PostForm.Get("token"), r.PostForm.Get("token_type_hint")
	} else {
		var req struct {
			Token string `json:"token"`
			Hint  string `json:"token_type_hint"`
		}
		if !s.decode(w, r, &req) {
			return
		}
		token, hint = req.Token, req.Hint
	}
	res, err := s.deps.Service.Introspect(r.Context(), token, hint)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// AdminListSigningKeys handles GET /v1/admin/signing-keys.
func (s *Server) AdminListSigningKeys(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.admin(w, r, service.ScopeAppsRead); !ok {
		return
	}
	keys, err := s.deps.Service.AdminListSigningKeys(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := api.SigningKeyList{Data: make([]api.SigningKey, len(keys))}
	for i, k := range keys {
		out.Data[i] = api.SigningKey{Kid: k.Kid, Alg: k.Alg, Status: api.SigningKeyStatus(k.Status), CreatedAt: k.CreatedAt,
			ActivatedAt: k.ActivatedAt, RetiredAt: k.RetiredAt, RevokedAt: k.RevokedAt}
	}
	writeJSON(w, http.StatusOK, out)
}

// AdminRevokeSigningKey handles POST /v1/admin/signing-keys/{kid}/revoke.
func (s *Server) AdminRevokeSigningKey(w http.ResponseWriter, r *http.Request, kid string) {
	a, ok := s.admin(w, r, service.ScopeSigningKeys)
	if !ok {
		return
	}
	if err := s.deps.Service.AdminRevokeSigningKey(r.Context(), s.meta(r), a.Actor, kid); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// AdminListOperators handles GET /v1/admin/operators.
func (s *Server) AdminListOperators(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w, r, service.ScopeUsersRead)
	if !ok {
		return
	}
	// Operators span the deployment; one limited to some projects must not
	// see the others' staff.
	if a.Restricted() {
		s.fail(w, r, service.ErrForbidden)
		return
	}
	ops, err := s.deps.Service.AdminListOperators(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	limits, err := s.deps.Service.OperatorProjects(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := api.OperatorList{Data: make([]api.Operator, len(ops))}
	for i, u := range ops {
		out.Data[i] = api.Operator{UserId: u.ID, Email: u.Email, DisplayName: u.DisplayName, Role: api.OperatorRole(*u.AdminRole)}
		if u.OperatorRestricted {
			projects := limits[u.ID]
			if projects == nil {
				projects = []uuid.UUID{}
			}
			out.Data[i].Projects = &projects
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// AdminSetOperatorProjects handles PUT /v1/admin/operators/{user_id}/projects.
func (s *Server) AdminSetOperatorProjects(w http.ResponseWriter, r *http.Request, id api.UserId) {
	a, ok := s.admin(w, r, service.ScopeOperators)
	if !ok {
		return
	}
	var req struct {
		Projects *[]string `json:"projects"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	var refs []string
	if req.Projects != nil {
		refs = *req.Projects
		if refs == nil {
			refs = []string{}
		}
	}
	if err := s.deps.Service.AdminSetOperatorProjects(r.Context(), s.meta(r), a.Actor, id, refs); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// AdminSetOperatorRole handles PUT /v1/admin/operators/{user_id}.
func (s *Server) AdminSetOperatorRole(w http.ResponseWriter, r *http.Request, id api.UserId) {
	a, ok := s.admin(w, r, service.ScopeOperators)
	if !ok {
		return
	}
	var req struct {
		Role *string `json:"role"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	role := ""
	if req.Role != nil {
		role = *req.Role
	}
	if err := s.deps.Service.AdminSetOperatorRole(r.Context(), s.meta(r), a.Actor, id, role); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- organizations -----------------------------------------------------------

func orgInput(body patch) (service.OrgInput, bool) {
	var in service.OrgInput
	ok := body.get("name", &in.Name) && body.get("slug", &in.Slug) && body.get("requires_mfa", &in.RequiresMFA)
	in.Metadata = body.raw("metadata")
	return in, ok
}

// AdminListOrgs handles GET /v1/admin/orgs.
func (s *Server) AdminListOrgs(w http.ResponseWriter, r *http.Request, params api.AdminListOrgsParams) {
	if _, ok := s.admin(w, r, service.ScopeOrgsRead); !ok {
		return
	}
	limit := 0
	if params.Limit != nil {
		limit = *params.Limit
	}
	orgs, err := s.deps.Service.AdminListOrgs(r.Context(), optStr(params.Q), limit)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := api.OrganizationList{Data: make([]api.Organization, len(orgs))}
	for i, o := range orgs {
		out.Data[i] = toOrg(o)
	}
	writeJSON(w, http.StatusOK, out)
}

// AdminCreateOrg handles POST /v1/admin/orgs.
func (s *Server) AdminCreateOrg(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w, r, service.ScopeOrgsWrite)
	if !ok {
		return
	}
	var body patch
	if !s.decode(w, r, &body) {
		return
	}
	in, ok := orgInput(body)
	if !ok {
		s.fail(w, r, errBadBody)
		return
	}
	org, err := s.deps.Service.AdminCreateOrg(r.Context(), s.meta(r), a.Actor, in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, toOrg(org))
}

// AdminGetOrg handles GET /v1/admin/orgs/{org_id}.
func (s *Server) AdminGetOrg(w http.ResponseWriter, r *http.Request, id api.OrgId) {
	if _, ok := s.admin(w, r, service.ScopeOrgsRead); !ok {
		return
	}
	org, err := s.deps.Service.AdminGetOrg(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toOrg(org))
}

// AdminUpdateOrg handles PATCH /v1/admin/orgs/{org_id}.
func (s *Server) AdminUpdateOrg(w http.ResponseWriter, r *http.Request, id api.OrgId) {
	a, ok := s.admin(w, r, service.ScopeOrgsWrite)
	if !ok {
		return
	}
	var body patch
	if !s.decode(w, r, &body) {
		return
	}
	in, ok := orgInput(body)
	if !ok {
		s.fail(w, r, errBadBody)
		return
	}
	org, err := s.deps.Service.AdminUpdateOrg(r.Context(), s.meta(r), a.Actor, id, in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toOrg(org))
}

// AdminDeleteOrg handles DELETE /v1/admin/orgs/{org_id}.
func (s *Server) AdminDeleteOrg(w http.ResponseWriter, r *http.Request, id api.OrgId) {
	a, ok := s.admin(w, r, service.ScopeOrgsWrite)
	if !ok {
		return
	}
	if err := s.deps.Service.AdminDeleteOrg(r.Context(), s.meta(r), a.Actor, id); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// AdminListOrgMembers handles GET /v1/admin/orgs/{org_id}/members.
func (s *Server) AdminListOrgMembers(w http.ResponseWriter, r *http.Request, id api.OrgId) {
	if _, ok := s.admin(w, r, service.ScopeOrgsRead); !ok {
		return
	}
	rows, err := s.deps.Service.AdminListMembers(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := api.MemberList{Data: make([]api.Member, len(rows))}
	for i, m := range rows {
		out.Data[i] = api.Member{UserId: m.UserID, Email: m.Email, DisplayName: m.DisplayName, Role: m.RoleKey,
			Status: api.UserStatus(m.Status), CreatedAt: m.CreatedAt}
	}
	writeJSON(w, http.StatusOK, out)
}

// AdminSetOrgMember handles PUT /v1/admin/orgs/{org_id}/members/{user_id}.
func (s *Server) AdminSetOrgMember(w http.ResponseWriter, r *http.Request, orgID api.OrgId, userID api.UserId) {
	a, ok := s.admin(w, r, service.ScopeOrgsWrite)
	if !ok {
		return
	}
	var req struct {
		Role string `json:"role"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	if _, err := s.deps.Service.AdminSetMember(r.Context(), s.meta(r), a.Actor, orgID, userID, req.Role); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// AdminRemoveOrgMember handles DELETE /v1/admin/orgs/{org_id}/members/{user_id}.
func (s *Server) AdminRemoveOrgMember(w http.ResponseWriter, r *http.Request, orgID api.OrgId, userID api.UserId) {
	a, ok := s.admin(w, r, service.ScopeOrgsWrite)
	if !ok {
		return
	}
	if err := s.deps.Service.AdminRemoveMember(r.Context(), s.meta(r), a.Actor, orgID, userID); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// AdminListOrgInvitations handles GET /v1/admin/orgs/{org_id}/invitations.
func (s *Server) AdminListOrgInvitations(w http.ResponseWriter, r *http.Request, id api.OrgId) {
	if _, ok := s.admin(w, r, service.ScopeOrgsRead); !ok {
		return
	}
	rows, err := s.deps.Service.AdminListInvitations(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := api.InvitationList{Data: make([]api.Invitation, len(rows))}
	for i, inv := range rows {
		out.Data[i] = api.Invitation{Id: inv.ID, Email: inv.Email, Role: inv.RoleKey, ExpiresAt: inv.ExpiresAt, CreatedAt: inv.CreatedAt}
	}
	writeJSON(w, http.StatusOK, out)
}

// AdminInviteOrgMember handles POST /v1/admin/orgs/{org_id}/invitations.
func (s *Server) AdminInviteOrgMember(w http.ResponseWriter, r *http.Request, id api.OrgId) {
	a, ok := s.admin(w, r, service.ScopeOrgsWrite)
	if !ok {
		return
	}
	var req struct {
		Email string    `json:"email"`
		Role  string    `json:"role"`
		AppID uuid.UUID `json:"app_id"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	inv, err := s.deps.Service.AdminInvite(r.Context(), s.meta(r), a.Actor, id, req.AppID, req.Email, req.Role)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, api.Invitation{Id: inv.ID, Email: inv.Email, Role: req.Role, ExpiresAt: inv.ExpiresAt, CreatedAt: inv.CreatedAt})
}

// AdminRevokeOrgInvitation handles DELETE /v1/admin/orgs/{org_id}/invitations/{invitation_id}.
func (s *Server) AdminRevokeOrgInvitation(w http.ResponseWriter, r *http.Request, orgID api.OrgId, invitationID uuid.UUID) {
	a, ok := s.admin(w, r, service.ScopeOrgsWrite)
	if !ok {
		return
	}
	if err := s.deps.Service.AdminRevokeInvitation(r.Context(), s.meta(r), a.Actor, orgID, invitationID); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- roles ----------------------------------------------------------------------

func toRole(r service.RoleWithPermissions) api.Role {
	return api.Role{Id: r.Role.ID, Key: r.Role.Key, Name: r.Role.Name, Description: r.Role.Description, Permissions: r.Permissions, RequiresMfa: &r.Role.RequiresMfa}
}

// AdminListRoles handles GET /v1/admin/roles.
func (s *Server) AdminListRoles(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.admin(w, r, service.ScopeRolesRead); !ok {
		return
	}
	roles, err := s.deps.Service.AdminListRoles(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := api.RoleList{Data: make([]api.Role, len(roles))}
	for i, role := range roles {
		out.Data[i] = toRole(role)
	}
	writeJSON(w, http.StatusOK, out)
}

func roleInput(body patch) (service.RoleInput, bool) {
	var in service.RoleInput
	ok := body.get("key", &in.Key) && body.get("name", &in.Name) && body.get("description", &in.Description) && body.get("permissions", &in.Permissions) &&
		body.get("requires_mfa", &in.RequiresMFA)
	_, in.SetPermissions = body["permissions"]
	return in, ok
}

// AdminCreateRole handles POST /v1/admin/roles.
func (s *Server) AdminCreateRole(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w, r, service.ScopeRolesWrite)
	if !ok {
		return
	}
	var body patch
	if !s.decode(w, r, &body) {
		return
	}
	in, ok := roleInput(body)
	if !ok {
		s.fail(w, r, errBadBody)
		return
	}
	role, err := s.deps.Service.AdminCreateRole(r.Context(), s.meta(r), a.Actor, in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, toRole(role))
}

// AdminUpdateRole handles PATCH /v1/admin/roles/{role_id}.
func (s *Server) AdminUpdateRole(w http.ResponseWriter, r *http.Request, id uuid.UUID) {
	a, ok := s.admin(w, r, service.ScopeRolesWrite)
	if !ok {
		return
	}
	var body patch
	if !s.decode(w, r, &body) {
		return
	}
	in, ok := roleInput(body)
	if !ok {
		s.fail(w, r, errBadBody)
		return
	}
	if err := s.deps.Service.AdminUpdateRole(r.Context(), s.meta(r), a.Actor, id, in); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// AdminDeleteRole handles DELETE /v1/admin/roles/{role_id}.
func (s *Server) AdminDeleteRole(w http.ResponseWriter, r *http.Request, id uuid.UUID) {
	a, ok := s.admin(w, r, service.ScopeRolesWrite)
	if !ok {
		return
	}
	if err := s.deps.Service.AdminDeleteRole(r.Context(), s.meta(r), a.Actor, id); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- webhooks -----------------------------------------------------------------

func toWebhook(e dbgen.WebhookEndpoint) api.Webhook {
	return api.Webhook{Id: e.ID, Url: e.Url, Description: e.Description, EventTypes: e.EventTypes, Enabled: e.Enabled,
		CreatedAt: e.CreatedAt, UpdatedAt: e.UpdatedAt}
}

func webhookCreated(e dbgen.WebhookEndpoint, secret string) api.WebhookCreated {
	out := api.WebhookCreated{Webhook: toWebhook(e)}
	if secret != "" {
		out.Secret = &secret
	}
	return out
}

func webhookInput(body patch) (service.WebhookInput, bool) {
	var in service.WebhookInput
	ok := body.get("url", &in.URL) && body.get("description", &in.Description) && body.get("event_types", &in.EventTypes) && body.get("enabled", &in.Enabled)
	return in, ok
}

// AdminListWebhooks handles GET /v1/admin/webhooks.
func (s *Server) AdminListWebhooks(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.admin(w, r, service.ScopeWebhooksRead); !ok {
		return
	}
	eps, err := s.deps.Service.AdminListWebhooks(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := api.WebhookList{Data: make([]api.Webhook, len(eps)), EventTypes: service.AllEventTypes}
	for i, e := range eps {
		out.Data[i] = toWebhook(e)
	}
	writeJSON(w, http.StatusOK, out)
}

// AdminCreateWebhook handles POST /v1/admin/webhooks.
func (s *Server) AdminCreateWebhook(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w, r, service.ScopeWebhooksWrite)
	if !ok {
		return
	}
	var body patch
	if !s.decode(w, r, &body) {
		return
	}
	in, ok := webhookInput(body)
	if !ok {
		s.fail(w, r, errBadBody)
		return
	}
	ep, secret, err := s.deps.Service.AdminCreateWebhook(r.Context(), s.meta(r), a.Actor, in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, webhookCreated(ep, secret))
}

// AdminGetWebhook handles GET /v1/admin/webhooks/{webhook_id}.
func (s *Server) AdminGetWebhook(w http.ResponseWriter, r *http.Request, id api.WebhookId) {
	if _, ok := s.admin(w, r, service.ScopeWebhooksRead); !ok {
		return
	}
	ep, err := s.deps.Service.AdminGetWebhook(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toWebhook(ep))
}

// AdminUpdateWebhook handles PATCH /v1/admin/webhooks/{webhook_id}.
func (s *Server) AdminUpdateWebhook(w http.ResponseWriter, r *http.Request, id api.WebhookId) {
	a, ok := s.admin(w, r, service.ScopeWebhooksWrite)
	if !ok {
		return
	}
	var body patch
	if !s.decode(w, r, &body) {
		return
	}
	in, ok := webhookInput(body)
	var rotate bool
	if !ok || !body.get("rotate_secret", &rotate) {
		s.fail(w, r, errBadBody)
		return
	}
	ep, secret, err := s.deps.Service.AdminUpdateWebhook(r.Context(), s.meta(r), a.Actor, id, in, rotate)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, webhookCreated(ep, secret))
}

// AdminDeleteWebhook handles DELETE /v1/admin/webhooks/{webhook_id}.
func (s *Server) AdminDeleteWebhook(w http.ResponseWriter, r *http.Request, id api.WebhookId) {
	a, ok := s.admin(w, r, service.ScopeWebhooksWrite)
	if !ok {
		return
	}
	if err := s.deps.Service.AdminDeleteWebhook(r.Context(), s.meta(r), a.Actor, id); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func toDelivery(id, eventID uuid.UUID, eventType, status string, attempts int32, code *int32, lastErr *string, created time.Time, delivered *time.Time) api.Delivery {
	d := api.Delivery{Id: id, EventId: eventID, Status: api.DeliveryStatus(status), Attempts: int(attempts), LastError: lastErr,
		CreatedAt: created, DeliveredAt: delivered}
	if eventType != "" {
		d.EventType = &eventType
	}
	if code != nil {
		c := int(*code)
		d.LastStatusCode = &c
	}
	return d
}

// AdminListWebhookDeliveries handles GET /v1/admin/webhooks/{webhook_id}/deliveries.
func (s *Server) AdminListWebhookDeliveries(w http.ResponseWriter, r *http.Request, id api.WebhookId, params api.AdminListWebhookDeliveriesParams) {
	if _, ok := s.admin(w, r, service.ScopeWebhooksRead); !ok {
		return
	}
	limit := 0
	if params.Limit != nil {
		limit = *params.Limit
	}
	rows, err := s.deps.Service.AdminListDeliveries(r.Context(), id, limit)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := api.DeliveryList{Data: make([]api.Delivery, len(rows))}
	for i, d := range rows {
		out.Data[i] = toDelivery(d.ID, d.EventID, d.EventType, d.Status, d.Attempts, d.LastStatusCode, d.LastError, d.CreatedAt, d.DeliveredAt)
	}
	writeJSON(w, http.StatusOK, out)
}

// AdminTestWebhook handles POST /v1/admin/webhooks/{webhook_id}/test.
func (s *Server) AdminTestWebhook(w http.ResponseWriter, r *http.Request, id api.WebhookId) {
	a, ok := s.admin(w, r, service.ScopeWebhooksWrite)
	if !ok {
		return
	}
	if err := s.deps.Service.AdminSendTestWebhook(r.Context(), s.meta(r), a.Actor, id); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusAccepted, accepted)
}

// AdminReplayDelivery handles POST /v1/admin/webhooks/deliveries/{delivery_id}/replay.
func (s *Server) AdminReplayDelivery(w http.ResponseWriter, r *http.Request, id uuid.UUID) {
	a, ok := s.admin(w, r, service.ScopeWebhooksWrite)
	if !ok {
		return
	}
	d, err := s.deps.Service.AdminReplayDelivery(r.Context(), s.meta(r), a.Actor, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusAccepted, toDelivery(d.ID, d.EventID, "", d.Status, d.Attempts, d.LastStatusCode, d.LastError, d.CreatedAt, d.DeliveredAt))
}

// --- email templates ------------------------------------------------------

// AdminListEmailTemplates handles GET /v1/admin/email-templates.
func (s *Server) AdminListEmailTemplates(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.admin(w, r, service.ScopeTemplatesRead); !ok {
		return
	}
	views, err := s.deps.Service.AdminListTemplates(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := api.EmailTemplateList{Data: make([]api.EmailTemplate, len(views)),
		Variables: []string{"{{.AppName}}", "{{.Link}}", "{{.Token}}", "{{.ExpiresIn}}", "{{.Detail}}"}}
	for i, v := range views {
		t := api.EmailTemplate{Kind: v.Kind, DefaultSubject: v.DefaultSubject, DefaultText: v.DefaultText}
		if v.Override != nil {
			t.Subject, t.Text, t.Html, t.UpdatedAt = v.Override.Subject, v.Override.TextBody, v.Override.HtmlBody, &v.Override.UpdatedAt
		}
		out.Data[i] = t
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) templateBody(w http.ResponseWriter, r *http.Request) (ogmail.Override, bool) {
	var req struct {
		Subject *string `json:"subject"`
		Text    *string `json:"text"`
		HTML    *string `json:"html"`
	}
	if !s.decode(w, r, &req) {
		return ogmail.Override{}, false
	}
	blankToNil := func(p *string) *string {
		if p == nil || strings.TrimSpace(*p) == "" {
			return nil
		}
		return p
	}
	return ogmail.Override{Subject: blankToNil(req.Subject), Text: blankToNil(req.Text), HTML: blankToNil(req.HTML)}, true
}

// AdminSetEmailTemplate handles PUT /v1/admin/email-templates/{kind}.
func (s *Server) AdminSetEmailTemplate(w http.ResponseWriter, r *http.Request, kind api.TemplateKind) {
	a, ok := s.admin(w, r, service.ScopeTemplatesWrite)
	if !ok {
		return
	}
	o, ok := s.templateBody(w, r)
	if !ok {
		return
	}
	if _, err := s.deps.Service.AdminSetTemplate(r.Context(), s.meta(r), a.Actor, kind, o); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// AdminResetEmailTemplate handles DELETE /v1/admin/email-templates/{kind}.
func (s *Server) AdminResetEmailTemplate(w http.ResponseWriter, r *http.Request, kind api.TemplateKind) {
	a, ok := s.admin(w, r, service.ScopeTemplatesWrite)
	if !ok {
		return
	}
	if err := s.deps.Service.AdminDeleteTemplate(r.Context(), s.meta(r), a.Actor, kind); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// AdminPreviewEmailTemplate handles POST /v1/admin/email-templates/{kind}/preview.
func (s *Server) AdminPreviewEmailTemplate(w http.ResponseWriter, r *http.Request, kind api.TemplateKind) {
	if _, ok := s.admin(w, r, service.ScopeTemplatesRead); !ok {
		return
	}
	o, ok := s.templateBody(w, r)
	if !ok {
		return
	}
	msg, err := s.deps.Service.AdminPreviewTemplate(r.Context(), kind, o)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := api.EmailPreview{Subject: msg.Subject, Text: msg.Text}
	if msg.HTML != "" {
		out.Html = &msg.HTML
	}
	writeJSON(w, http.StatusOK, out)
}

// AdminStartUserImport handles POST /v1/admin/user-imports.
func (s *Server) AdminStartUserImport(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w, r, service.ScopeUsersWrite)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<20)
	mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	var (
		rows   []service.ImportUser
		errs   []service.ImportError
		format = "json"
	)
	switch mt {
	case "text/csv":
		format = "csv"
		var err error
		rows, errs, err = service.ParseImportCSV(r.Body)
		var (
			tooBig *http.MaxBytesError
			svcErr *service.Error
		)
		switch {
		case errors.As(err, &tooBig):
			writeProblem(w, r, http.StatusRequestEntityTooLarge, "request_too_large", "The upload is larger than 64 MiB.")
			return
		case errors.As(err, &svcErr):
			s.fail(w, r, err)
			return
		case err != nil:
			writeProblem(w, r, http.StatusBadRequest, "invalid_request", "The upload couldn't be read.")
			return
		}
	case "application/json", "":
		var req struct {
			Users []service.ImportUser `json:"users"`
		}
		if !s.decode(w, r, &req) {
			return
		}
		rows = req.Users
	default:
		writeProblem(w, r, http.StatusUnsupportedMediaType, "unsupported_media_type", "Send application/json or text/csv.")
		return
	}
	imp, err := s.deps.Service.StartUserImport(r.Context(), s.meta(r), a.Actor, format, rows, errs)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("Location", "/v1/admin/user-imports/"+imp.ID.String())
	writeJSON(w, http.StatusAccepted, imp)
}

// AdminListUserImports handles GET /v1/admin/user-imports.
func (s *Server) AdminListUserImports(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.admin(w, r, service.ScopeUsersRead); !ok {
		return
	}
	list, err := s.deps.Service.ListUserImports(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": list})
}

// AdminGetUserImport handles GET /v1/admin/user-imports/{import_id}.
func (s *Server) AdminGetUserImport(w http.ResponseWriter, r *http.Request, id uuid.UUID) {
	if _, ok := s.admin(w, r, service.ScopeUsersRead); !ok {
		return
	}
	imp, err := s.deps.Service.GetUserImport(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, imp)
}

// AdminGetProjectSettings handles GET /v1/admin/project-settings.
func (s *Server) AdminGetProjectSettings(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.admin(w, r, service.ScopeAppsRead); !ok {
		return
	}
	v, err := s.deps.Service.AdminGetProjectSettings(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// AdminSetProjectSettings handles PUT /v1/admin/project-settings.
func (s *Server) AdminSetProjectSettings(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w, r, service.ScopeAppsWrite)
	if !ok {
		return
	}
	var raw json.RawMessage
	if !s.decode(w, r, &raw) {
		return
	}
	// Only the listed settings exist: a misspelt one is an error, not
	// silently ignored.
	var in service.ProjectSettings
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		writeProblem(w, r, http.StatusUnprocessableEntity, "validation_failed", "Unknown or malformed setting: "+strings.TrimPrefix(err.Error(), "json: "))
		return
	}
	v, err := s.deps.Service.AdminSetProjectSettings(r.Context(), s.meta(r), a.Actor, in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// AdminGetProjectIssuer handles GET /v1/admin/project-issuer.
func (s *Server) AdminGetProjectIssuer(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.admin(w, r, service.ScopeAppsRead); !ok {
		return
	}
	v, err := s.deps.Service.AdminGetIssuer(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// AdminSetProjectIssuer handles PUT /v1/admin/project-issuer.
func (s *Server) AdminSetProjectIssuer(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w, r, service.ScopeAppsWrite)
	if !ok {
		return
	}
	var req struct {
		OwnIssuer    *bool   `json:"own_issuer"`
		CustomDomain *string `json:"custom_domain"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	if req.OwnIssuer == nil {
		s.fail(w, r, &service.Error{Status: http.StatusUnprocessableEntity, Code: "validation_failed", Detail: "own_issuer is required."})
		return
	}
	v, err := s.deps.Service.AdminSetOwnIssuer(r.Context(), s.meta(r), a.Actor, *req.OwnIssuer, req.CustomDomain)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// AdminGetAppAppearance handles GET /v1/admin/apps/{app_id}/appearance.
func (s *Server) AdminGetAppAppearance(w http.ResponseWriter, r *http.Request, id api.AppId) {
	if _, ok := s.admin(w, r, service.ScopeAppsRead); !ok {
		return
	}
	a, err := s.deps.Service.AdminGetAppAppearance(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, a)
}

// AdminSetAppAppearance handles PUT /v1/admin/apps/{app_id}/appearance.
func (s *Server) AdminSetAppAppearance(w http.ResponseWriter, r *http.Request, id api.AppId) {
	a, ok := s.admin(w, r, service.ScopeAppsWrite)
	if !ok {
		return
	}
	var in service.Appearance
	if !s.decode(w, r, &in) {
		return
	}
	out, err := s.deps.Service.AdminSetAppAppearance(r.Context(), s.meta(r), a.Actor, id, in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}
