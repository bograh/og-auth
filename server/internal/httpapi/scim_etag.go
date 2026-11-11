package httpapi

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/google/uuid"

	"github.com/og-auth/og-auth/server/internal/service"
)

// SCIM resource versions (RFC 7644 §3.14): weak ETags from what the
// resource says, in meta.version and the ETag header. If-Match on a
// change refuses it with 412 when the resource has moved on; If-None-Match
// on a read answers 304 when it hasn't.

func etagOf(parts ...any) string {
	raw, _ := json.Marshal(parts)
	sum := sha256.Sum256(raw)
	return `W/"` + hex.EncodeToString(sum[:8]) + `"`
}

func userVersion(u service.SCIMUser) string {
	return etagOf(u.ID, u.UserName, u.Active, u.DisplayName, u.GivenName, u.FamilyName, u.ExternalID, u.LastModified.UnixNano())
}

// groupVersion: membership changes touch the group, so its last change
// covers its members too.
func groupVersion(g service.SCIMGroup) string {
	return etagOf(g.ID, g.DisplayName, g.ExternalID, g.LastModified.UnixNano())
}

// etagMatches reports whether an If-Match / If-None-Match header lists v.
func etagMatches(header, v string) bool {
	for _, t := range strings.Split(header, ",") {
		t = strings.TrimSpace(t)
		if t == "*" || t == v || strings.TrimPrefix(t, "W/") == strings.TrimPrefix(v, "W/") {
			return true
		}
	}
	return false
}

var errPreconditionFailed = &service.SCIMError{Status: http.StatusPreconditionFailed, Detail: "The resource has changed since that version. Read it again, then retry."}

// writeSCIMResource writes one resource with its ETag.
func writeSCIMResource(w http.ResponseWriter, status int, obj map[string]any, version string) {
	w.Header().Set("ETag", version)
	writeSCIM(w, status, obj)
}

// notModified answers a conditional read with 304 when nothing changed.
func notModified(w http.ResponseWriter, r *http.Request, version string) bool {
	if h := r.Header.Get("If-None-Match"); h != "" && etagMatches(h, version) {
		w.Header().Set("ETag", version)
		w.WriteHeader(http.StatusNotModified)
		return true
	}
	return false
}

// userPrecondition checks If-Match before a change to a user.
func (s *Server) userPrecondition(r *http.Request, conn *service.SCIMConn, id uuid.UUID) error {
	h := r.Header.Get("If-Match")
	if h == "" {
		return nil
	}
	u, err := s.deps.Service.SCIMGetUser(r.Context(), conn, id)
	if err != nil {
		return err
	}
	if !etagMatches(h, userVersion(u)) {
		return errPreconditionFailed
	}
	return nil
}

// groupPrecondition checks If-Match before a change to a group.
func (s *Server) groupPrecondition(r *http.Request, conn *service.SCIMConn, id uuid.UUID) error {
	h := r.Header.Get("If-Match")
	if h == "" {
		return nil
	}
	g, err := s.deps.Service.SCIMGetGroup(r.Context(), conn, id)
	if err != nil {
		return err
	}
	if !etagMatches(h, groupVersion(g)) {
		return errPreconditionFailed
	}
	return nil
}
