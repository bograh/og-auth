package httpapi

import (
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/og-auth/og-auth/server/internal/api"
	"github.com/og-auth/og-auth/server/internal/service"
)

// SCIM 2.0 Groups (RFC 7644).

func (s *Server) scimGroupJSON(g service.SCIMGroup, withMembers bool) map[string]any {
	out := map[string]any{
		"schemas": []string{scimGroupSchema}, "id": g.ID.String(), "displayName": g.DisplayName,
		"meta": map[string]any{
			"resourceType": "Group", "created": g.Created.UTC().Format(time.RFC3339),
			"lastModified": g.LastModified.UTC().Format(time.RFC3339),
			"location":     s.deps.Service.SCIMBaseURL() + "/Groups/" + g.ID.String(),
		},
	}
	if g.ExternalID != "" {
		out["externalId"] = g.ExternalID
	}
	if withMembers {
		members := make([]map[string]any, len(g.Members))
		for i, m := range g.Members {
			members[i] = map[string]any{"value": m.ID.String(), "display": m.Email,
				"$ref": s.deps.Service.SCIMBaseURL() + "/Users/" + m.ID.String()}
		}
		out["members"] = members
	}
	return out
}

func scimGroupInput(r *http.Request) (service.SCIMGroupInput, error) {
	var body struct {
		DisplayName string `json:"displayName"`
		ExternalID  string `json:"externalId"`
		Members     []struct {
			Value string `json:"value"`
		} `json:"members"`
	}
	if err := readSCIMBody(r, &body); err != nil {
		return service.SCIMGroupInput{}, err
	}
	in := service.SCIMGroupInput{DisplayName: body.DisplayName, ExternalID: body.ExternalID}
	for _, m := range body.Members {
		id, err := uuid.Parse(m.Value)
		if err != nil {
			return service.SCIMGroupInput{}, &service.SCIMError{Status: http.StatusBadRequest, ScimType: "invalidValue", Detail: "Member values are user IDs."}
		}
		in.Members = append(in.Members, id)
	}
	return in, nil
}

// ScimListGroups handles GET /scim/v2/Groups.
func (s *Server) ScimListGroups(w http.ResponseWriter, r *http.Request, params api.ScimListGroupsParams) {
	r, conn, ok := s.scimAuth(w, r)
	if !ok {
		return
	}
	var name, external *string
	if params.Filter != nil && *params.Filter != "" {
		m := scimGroupFilter.FindStringSubmatch(*params.Filter)
		if m == nil {
			s.scimFail(w, r, &service.SCIMError{Status: http.StatusBadRequest, ScimType: "invalidFilter",
				Detail: `Supported filters: displayName or externalId eq "...".`})
			return
		}
		v := m[2]
		if strings.EqualFold(m[1], "displayName") {
			name = &v
		} else {
			external = &v
		}
	}
	start, count := 1, 100
	if params.StartIndex != nil {
		start = *params.StartIndex
	}
	if params.Count != nil {
		count = *params.Count
	}
	withMembers := params.ExcludedAttributes == nil || !strings.Contains(strings.ToLower(*params.ExcludedAttributes), "members")
	groups, total, err := s.deps.Service.SCIMListGroups(r.Context(), conn, name, external, start, count, withMembers)
	if err != nil {
		s.scimFail(w, r, err)
		return
	}
	res := make([]map[string]any, len(groups))
	for i, g := range groups {
		res[i] = s.scimGroupJSON(g, withMembers)
	}
	writeSCIM(w, http.StatusOK, map[string]any{
		"schemas": []string{scimListSchema}, "totalResults": total, "itemsPerPage": len(res), "startIndex": max(start, 1), "Resources": res,
	})
}

// ScimCreateGroup handles POST /scim/v2/Groups.
func (s *Server) ScimCreateGroup(w http.ResponseWriter, r *http.Request) {
	r, conn, ok := s.scimAuth(w, r)
	if !ok {
		return
	}
	in, err := scimGroupInput(r)
	if err != nil {
		s.scimFail(w, r, err)
		return
	}
	g, err := s.deps.Service.SCIMCreateGroup(r.Context(), s.meta(r), conn, in) //nolint:contextcheck // r carries the scoped context
	if err != nil {
		s.scimFail(w, r, err)
		return
	}
	w.Header().Set("Location", s.deps.Service.SCIMBaseURL()+"/Groups/"+g.ID.String())
	writeSCIM(w, http.StatusCreated, s.scimGroupJSON(g, true))
}

// ScimGetGroup handles GET /scim/v2/Groups/{group_id}.
func (s *Server) ScimGetGroup(w http.ResponseWriter, r *http.Request, id uuid.UUID) {
	r, conn, ok := s.scimAuth(w, r)
	if !ok {
		return
	}
	g, err := s.deps.Service.SCIMGetGroup(r.Context(), conn, id)
	if err != nil {
		s.scimFail(w, r, err)
		return
	}
	writeSCIM(w, http.StatusOK, s.scimGroupJSON(g, true))
}

// ScimReplaceGroup handles PUT /scim/v2/Groups/{group_id}.
func (s *Server) ScimReplaceGroup(w http.ResponseWriter, r *http.Request, id uuid.UUID) {
	r, conn, ok := s.scimAuth(w, r)
	if !ok {
		return
	}
	in, err := scimGroupInput(r)
	if err != nil {
		s.scimFail(w, r, err)
		return
	}
	g, err := s.deps.Service.SCIMReplaceGroup(r.Context(), s.meta(r), conn, id, in)
	if err != nil {
		s.scimFail(w, r, err)
		return
	}
	writeSCIM(w, http.StatusOK, s.scimGroupJSON(g, true))
}

// ScimPatchGroup handles PATCH /scim/v2/Groups/{group_id}.
func (s *Server) ScimPatchGroup(w http.ResponseWriter, r *http.Request, id uuid.UUID) {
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
	g, err := s.deps.Service.SCIMPatchGroup(r.Context(), s.meta(r), conn, id, body.Operations)
	if err != nil {
		s.scimFail(w, r, err)
		return
	}
	writeSCIM(w, http.StatusOK, s.scimGroupJSON(g, true))
}

// ScimDeleteGroup handles DELETE /scim/v2/Groups/{group_id}.
func (s *Server) ScimDeleteGroup(w http.ResponseWriter, r *http.Request, id uuid.UUID) {
	r, conn, ok := s.scimAuth(w, r)
	if !ok {
		return
	}
	if err := s.deps.Service.SCIMDeleteGroup(r.Context(), s.meta(r), conn, id); err != nil {
		s.scimFail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
