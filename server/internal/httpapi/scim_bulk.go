package httpapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/og-auth/og-auth/server/internal/service"
)

// SCIM bulk operations (RFC 7644 §3.7). Each operation runs through the
// same handler as its own request would, in order, so the rules are the
// same; a bulkId lets later operations refer to what earlier ones created.

const (
	maxBulkOps     = 100
	maxBulkBytes   = 1 << 20
	scimBulkSchema = "urn:ietf:params:scim:api:messages:2.0:BulkResponse"
)

var bulkRefRE = regexp.MustCompile(`bulkId:([A-Za-z0-9_.-]{1,64})`)

type bulkOp struct {
	Method  string          `json:"method"`
	BulkID  string          `json:"bulkId"`
	Version string          `json:"version"`
	Path    string          `json:"path"`
	Data    json.RawMessage `json:"data"`
}

// ScimBulk handles POST /scim/v2/Bulk.
func (s *Server) ScimBulk(w http.ResponseWriter, r *http.Request) {
	r, _, ok := s.scimAuth(w, r)
	if !ok {
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBulkBytes))
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) {
		s.scimFail(w, r, &service.SCIMError{Status: http.StatusRequestEntityTooLarge, ScimType: "tooMany", Detail: "The bulk request is larger than 1 MiB."})
		return
	}
	var req struct {
		FailOnErrors int      `json:"failOnErrors"`
		Operations   []bulkOp `json:"Operations"`
	}
	if err != nil || json.Unmarshal(raw, &req) != nil {
		s.scimFail(w, r, &service.SCIMError{Status: http.StatusBadRequest, ScimType: "invalidSyntax", Detail: "The body is not a valid BulkRequest."})
		return
	}
	if len(req.Operations) > maxBulkOps {
		s.scimFail(w, r, &service.SCIMError{Status: http.StatusRequestEntityTooLarge, ScimType: "tooMany", Detail: "At most 100 operations per bulk request."})
		return
	}
	created := map[string]string{} // bulkId -> resource ID
	results := []map[string]any{}
	failures := 0
	for _, op := range req.Operations {
		if req.FailOnErrors > 0 && failures >= req.FailOnErrors {
			break
		}
		res := s.runBulkOp(r, op, created)
		if code, _ := strconv.Atoi(res["status"].(string)); code >= 400 {
			failures++
		}
		results = append(results, res)
	}
	writeSCIM(w, http.StatusOK, map[string]any{"schemas": []string{scimBulkSchema}, "Operations": results})
}

//nolint:contextcheck // each sub-request carries r's context
func (s *Server) runBulkOp(r *http.Request, op bulkOp, created map[string]string) map[string]any {
	out := map[string]any{"method": strings.ToUpper(op.Method)}
	if op.BulkID != "" {
		out["bulkId"] = op.BulkID
	}
	fail := func(status int, scimType, detail string) map[string]any {
		resp := map[string]any{"schemas": []string{scimErrorSchema}, "status": strconv.Itoa(status), "detail": detail}
		if scimType != "" {
			resp["scimType"] = scimType
		}
		out["status"], out["response"] = strconv.Itoa(status), resp
		return out
	}
	// Resolve bulkId references in the path and the data.
	unresolved := ""
	resolve := func(s string) string {
		return bulkRefRE.ReplaceAllStringFunc(s, func(m string) string {
			id, ok := created[m[len("bulkId:"):]]
			if !ok {
				unresolved = m
				return m
			}
			return id
		})
	}
	path, data := resolve(op.Path), resolve(string(op.Data))
	if unresolved != "" {
		return fail(http.StatusConflict, "invalidValue", "No earlier operation created "+unresolved+".")
	}
	method := strings.ToUpper(op.Method)
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) == 0 || (parts[0] != "Users" && parts[0] != "Groups") || len(parts) > 2 {
		return fail(http.StatusBadRequest, "invalidPath", "Bulk paths are /Users, /Groups, /Users/{id} or /Groups/{id}.")
	}
	var id uuid.UUID
	if len(parts) == 2 {
		var err error
		if id, err = uuid.Parse(parts[1]); err != nil {
			return fail(http.StatusNotFound, "", "No such resource.")
		}
	}
	if (method == http.MethodPost) != (len(parts) == 1) {
		return fail(http.StatusBadRequest, "invalidPath", "POST goes to a collection; PUT, PATCH and DELETE to a resource.")
	}
	sub, err := http.NewRequestWithContext(r.Context(), method, "/scim/v2"+path, bytes.NewReader([]byte(data)))
	if err != nil {
		return fail(http.StatusBadRequest, "invalidPath", "Invalid path.")
	}
	sub.Header = r.Header.Clone()
	sub.Header.Del("If-Match")
	if op.Version != "" {
		sub.Header.Set("If-Match", op.Version)
	}
	sub.RemoteAddr = r.RemoteAddr
	rec := httptest.NewRecorder()
	switch {
	case method == http.MethodPost && parts[0] == "Users":
		s.ScimCreateUser(rec, sub)
	case method == http.MethodPost:
		s.ScimCreateGroup(rec, sub)
	case method == http.MethodPut && parts[0] == "Users":
		s.ScimReplaceUser(rec, sub, id)
	case method == http.MethodPut:
		s.ScimReplaceGroup(rec, sub, id)
	case method == http.MethodPatch && parts[0] == "Users":
		s.ScimPatchUser(rec, sub, id)
	case method == http.MethodPatch:
		s.ScimPatchGroup(rec, sub, id)
	case method == http.MethodDelete && parts[0] == "Users":
		s.ScimDeleteUser(rec, sub, id)
	case method == http.MethodDelete:
		s.ScimDeleteGroup(rec, sub, id)
	default:
		return fail(http.StatusMethodNotAllowed, "", "Bulk operations are POST, PUT, PATCH or DELETE.")
	}
	out["status"] = strconv.Itoa(rec.Code)
	if loc := rec.Header().Get("Location"); loc != "" {
		out["location"] = loc
		if op.BulkID != "" {
			created[op.BulkID] = loc[strings.LastIndex(loc, "/")+1:]
		}
	} else if len(parts) == 2 {
		out["location"] = s.deps.Service.SCIMBaseURL() + path
	}
	if v := rec.Header().Get("ETag"); v != "" {
		out["version"] = v
	}
	if rec.Code >= 400 {
		var resp any
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		out["response"] = resp
	}
	return out
}
