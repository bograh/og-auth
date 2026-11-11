package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/og-auth/og-auth/server/internal/api"
	"github.com/og-auth/og-auth/server/internal/service"
)

// SCIM 2.0 provisioning (RFC 7643, RFC 7644).

const (
	scimUserSchema  = "urn:ietf:params:scim:schemas:core:2.0:User"
	scimGroupSchema = "urn:ietf:params:scim:schemas:core:2.0:Group"
	scimListSchema  = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	scimErrorSchema = "urn:ietf:params:scim:api:messages:2.0:Error"
	scimContentType = "application/scim+json"
)

func writeSCIM(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", scimContentType)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) scimFail(w http.ResponseWriter, r *http.Request, err error) {
	var se *service.SCIMError
	var e *service.Error
	switch {
	case errors.As(err, &se):
	case errors.As(err, &e):
		se = &service.SCIMError{Status: e.Status, Detail: e.Detail}
		if e.RetryAfter > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(int(e.RetryAfter.Seconds())+1))
		}
	default:
		s.fail(w, r, err)
		return
	}
	if se.Status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Bearer realm="scim"`)
	}
	body := map[string]any{"schemas": []string{scimErrorSchema}, "status": strconv.Itoa(se.Status), "detail": se.Detail}
	if se.ScimType != "" {
		body["scimType"] = se.ScimType
	}
	writeSCIM(w, se.Status, body)
}

// scimAuth authenticates the SCIM token and returns the request scoped to
// the connection's project.
func (s *Server) scimAuth(w http.ResponseWriter, r *http.Request) (*http.Request, *service.SCIMConn, bool) {
	ctx, conn, err := s.deps.Service.AuthenticateSCIM(r.Context(), s.meta(r), bearer(r))
	if err != nil {
		s.scimFail(w, r, err)
		return nil, nil, false
	}
	return r.WithContext(ctx), conn, true
}

func (s *Server) scimUserJSON(u service.SCIMUser) map[string]any {
	out := map[string]any{
		"schemas": []string{scimUserSchema}, "id": u.ID.String(), "userName": u.UserName, "active": u.Active,
		"emails": []map[string]any{{"value": u.UserName, "primary": true, "type": "work"}},
		"meta": map[string]any{
			"resourceType": "User", "created": u.Created.UTC().Format(time.RFC3339),
			"lastModified": u.LastModified.UTC().Format(time.RFC3339),
			"location":     s.deps.Service.SCIMBaseURL() + "/Users/" + u.ID.String(),
			"version":      userVersion(u),
		},
	}
	if u.ExternalID != "" {
		out["externalId"] = u.ExternalID
	}
	if u.DisplayName != "" {
		out["displayName"] = u.DisplayName
	}
	if u.GivenName != "" || u.FamilyName != "" || u.DisplayName != "" {
		out["name"] = map[string]any{"givenName": u.GivenName, "familyName": u.FamilyName, "formatted": u.DisplayName}
	}
	return out
}

func readSCIMBody(r *http.Request, v any) error {
	raw, err := io.ReadAll(r.Body)
	if err != nil || json.Unmarshal(raw, v) != nil {
		return &service.SCIMError{Status: http.StatusBadRequest, ScimType: "invalidSyntax", Detail: "The body is not valid SCIM JSON."}
	}
	return nil
}

func scimInput(r *http.Request) (service.SCIMUserInput, error) {
	var body struct {
		UserName    string `json:"userName"`
		ExternalID  string `json:"externalId"`
		DisplayName string `json:"displayName"`
		Active      *bool  `json:"active"`
		Name        struct {
			GivenName  string `json:"givenName"`
			FamilyName string `json:"familyName"`
		} `json:"name"`
		Emails []struct {
			Value   string `json:"value"`
			Primary bool   `json:"primary"`
		} `json:"emails"`
	}
	if err := readSCIMBody(r, &body); err != nil {
		return service.SCIMUserInput{}, err
	}
	in := service.SCIMUserInput{
		UserName: body.UserName, ExternalID: body.ExternalID, DisplayName: body.DisplayName, Active: body.Active,
		GivenName: body.Name.GivenName, FamilyName: body.Name.FamilyName,
	}
	if in.UserName == "" {
		for _, e := range body.Emails {
			if e.Primary || in.UserName == "" {
				in.UserName = e.Value
			}
		}
	}
	return in, nil
}

var scimSPConfig = map[string]any{
	"schemas":        []string{"urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"},
	"patch":          map[string]any{"supported": true},
	"bulk":           map[string]any{"supported": true, "maxOperations": maxBulkOps, "maxPayloadSize": maxBulkBytes},
	"filter":         map[string]any{"supported": true, "maxResults": 200},
	"changePassword": map[string]any{"supported": false},
	"sort":           map[string]any{"supported": true},
	"etag":           map[string]any{"supported": true},
	"authenticationSchemes": []map[string]any{{
		"type": "oauthbearertoken", "name": "Bearer token", "description": "The connection's SCIM token.", "primary": true,
	}},
}

// ScimServiceProviderConfig handles GET /scim/v2/ServiceProviderConfig.
func (s *Server) ScimServiceProviderConfig(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.scimAuth(w, r); !ok {
		return
	}
	writeSCIM(w, http.StatusOK, scimSPConfig)
}

// ScimResourceTypes handles GET /scim/v2/ResourceTypes.
func (s *Server) ScimResourceTypes(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.scimAuth(w, r); !ok {
		return
	}
	writeSCIM(w, http.StatusOK, map[string]any{
		"schemas": []string{scimListSchema}, "totalResults": 2, "itemsPerPage": 2, "startIndex": 1,
		"Resources": []map[string]any{{
			"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:ResourceType"},
			"id":      "User", "name": "User", "endpoint": "/Users", "schema": scimUserSchema,
		}, {
			"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:ResourceType"},
			"id":      "Group", "name": "Group", "endpoint": "/Groups", "schema": scimGroupSchema,
		}},
	})
}

// ScimSchemas handles GET /scim/v2/Schemas.
func (s *Server) ScimSchemas(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.scimAuth(w, r); !ok {
		return
	}
	attr := func(name, typ string, required bool) map[string]any {
		return map[string]any{"name": name, "type": typ, "multiValued": false, "required": required, "mutability": "readWrite", "returned": "default"}
	}
	writeSCIM(w, http.StatusOK, map[string]any{
		"schemas": []string{scimListSchema}, "totalResults": 2, "itemsPerPage": 2, "startIndex": 1,
		"Resources": []map[string]any{{
			"id": scimUserSchema, "name": "User",
			"attributes": []map[string]any{attr("userName", "string", true), attr("displayName", "string", false),
				attr("externalId", "string", false), attr("active", "boolean", false)},
		}, {
			"id": scimGroupSchema, "name": "Group",
			"attributes": []map[string]any{attr("displayName", "string", true), attr("externalId", "string", false),
				{"name": "members", "type": "complex", "multiValued": true, "required": false, "mutability": "readWrite", "returned": "default"}},
		}},
	})
}

// scimQuery reads filter, sorting and paging parameters.
func scimQuery(filter, sortBy, sortOrder *string, startIndex, count *int) (service.SCIMQuery, error) {
	q := service.SCIMQuery{StartIndex: 1, Count: 100}
	if filter != nil {
		f, err := service.ParseSCIMFilter(*filter)
		if err != nil {
			return q, err
		}
		q.Filter = f
	}
	if sortBy != nil {
		q.SortBy = *sortBy
	}
	if sortOrder != nil {
		switch strings.ToLower(*sortOrder) {
		case "ascending", "":
		case "descending":
			q.Descending = true
		default:
			return q, &service.SCIMError{Status: http.StatusBadRequest, ScimType: "invalidValue", Detail: "sortOrder is ascending or descending."}
		}
	}
	if startIndex != nil {
		q.StartIndex = *startIndex
	}
	if count != nil {
		q.Count = *count
	}
	return q, nil
}

// ScimListUsers handles GET /scim/v2/Users.
func (s *Server) ScimListUsers(w http.ResponseWriter, r *http.Request, params api.ScimListUsersParams) {
	r, conn, ok := s.scimAuth(w, r)
	if !ok {
		return
	}
	q, err := scimQuery(params.Filter, params.SortBy, (*string)(params.SortOrder), params.StartIndex, params.Count)
	if err != nil {
		s.scimFail(w, r, err)
		return
	}
	users, total, err := s.deps.Service.SCIMSearchUsers(r.Context(), conn, q)
	if err != nil {
		s.scimFail(w, r, err)
		return
	}
	res := make([]map[string]any, len(users))
	for i, u := range users {
		res[i] = s.scimUserJSON(u)
	}
	writeSCIM(w, http.StatusOK, map[string]any{
		"schemas": []string{scimListSchema}, "totalResults": total, "itemsPerPage": len(res), "startIndex": max(q.StartIndex, 1), "Resources": res,
	})
}

// ScimCreateUser handles POST /scim/v2/Users.
func (s *Server) ScimCreateUser(w http.ResponseWriter, r *http.Request) {
	r, conn, ok := s.scimAuth(w, r)
	if !ok {
		return
	}
	in, err := scimInput(r)
	if err != nil {
		s.scimFail(w, r, err)
		return
	}
	u, err := s.deps.Service.SCIMCreateUser(r.Context(), s.meta(r), conn, in) //nolint:contextcheck // r carries the scoped context; audit writes detach on purpose
	if err != nil {
		s.scimFail(w, r, err)
		return
	}
	w.Header().Set("Location", s.deps.Service.SCIMBaseURL()+"/Users/"+u.ID.String())
	writeSCIMResource(w, http.StatusCreated, s.scimUserJSON(u), userVersion(u))
}

// ScimGetUser handles GET /scim/v2/Users/{user_id}.
func (s *Server) ScimGetUser(w http.ResponseWriter, r *http.Request, id api.UserId) {
	r, conn, ok := s.scimAuth(w, r)
	if !ok {
		return
	}
	u, err := s.deps.Service.SCIMGetUser(r.Context(), conn, id)
	if err != nil {
		s.scimFail(w, r, err)
		return
	}
	if notModified(w, r, userVersion(u)) {
		return
	}
	writeSCIMResource(w, http.StatusOK, s.scimUserJSON(u), userVersion(u))
}

// ScimReplaceUser handles PUT /scim/v2/Users/{user_id}.
func (s *Server) ScimReplaceUser(w http.ResponseWriter, r *http.Request, id api.UserId) {
	r, conn, ok := s.scimAuth(w, r)
	if !ok {
		return
	}
	in, err := scimInput(r)
	if err == nil {
		err = s.userPrecondition(r, conn, id)
	}
	if err != nil {
		s.scimFail(w, r, err)
		return
	}
	u, err := s.deps.Service.SCIMReplaceUser(r.Context(), s.meta(r), conn, id, in)
	if err != nil {
		s.scimFail(w, r, err)
		return
	}
	writeSCIMResource(w, http.StatusOK, s.scimUserJSON(u), userVersion(u))
}

// ScimPatchUser handles PATCH /scim/v2/Users/{user_id}.
func (s *Server) ScimPatchUser(w http.ResponseWriter, r *http.Request, id api.UserId) {
	r, conn, ok := s.scimAuth(w, r)
	if !ok {
		return
	}
	var body struct {
		Operations []service.SCIMPatchOp `json:"Operations"`
	}
	if err := readSCIMBody(r, &body); err != nil {
		s.scimFail(w, r, err)
		return
	}
	if err := s.userPrecondition(r, conn, id); err != nil {
		s.scimFail(w, r, err)
		return
	}
	u, err := s.deps.Service.SCIMPatchUser(r.Context(), s.meta(r), conn, id, body.Operations)
	if err != nil {
		s.scimFail(w, r, err)
		return
	}
	writeSCIMResource(w, http.StatusOK, s.scimUserJSON(u), userVersion(u))
}

// ScimDeleteUser handles DELETE /scim/v2/Users/{user_id}.
func (s *Server) ScimDeleteUser(w http.ResponseWriter, r *http.Request, id api.UserId) {
	r, conn, ok := s.scimAuth(w, r)
	if !ok {
		return
	}
	if err := s.userPrecondition(r, conn, id); err != nil {
		s.scimFail(w, r, err)
		return
	}
	if err := s.deps.Service.SCIMDeleteUser(r.Context(), s.meta(r), conn, id); err != nil {
		s.scimFail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// AdminIssueSCIMToken handles POST /v1/admin/sso/connections/{connection_id}/scim-token.
func (s *Server) AdminIssueSCIMToken(w http.ResponseWriter, r *http.Request, id api.ConnectionId) {
	a, ok := s.admin(w, r, service.ScopeProvidersWrite)
	if !ok {
		return
	}
	token, err := s.deps.Service.AdminSetSCIMToken(r.Context(), s.meta(r), a.Actor, id, true)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]string{"token": token, "base_url": s.deps.Service.SCIMBaseURL()})
}

// AdminDisableSCIM handles DELETE /v1/admin/sso/connections/{connection_id}/scim-token.
func (s *Server) AdminDisableSCIM(w http.ResponseWriter, r *http.Request, id api.ConnectionId) {
	a, ok := s.admin(w, r, service.ScopeProvidersWrite)
	if !ok {
		return
	}
	if _, err := s.deps.Service.AdminSetSCIMToken(r.Context(), s.meta(r), a.Actor, id, false); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
