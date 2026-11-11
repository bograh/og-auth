package httpapi

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"html"
	"net/http"
	"net/url"
	"strings"

	"github.com/og-auth/og-auth/server/internal/api"
	"github.com/og-auth/og-auth/server/internal/service"
)

// SAML 2.0 service provider endpoints (AUTH-14).

// StartSSO handles POST /v1/sso/start.
func (s *Server) StartSSO(w http.ResponseWriter, r *http.Request) {
	var req api.SSOStartRequest
	if !s.decode(w, r, &req) {
		return
	}
	to, err := s.deps.Service.StartSSO(r.Context(), s.meta(r), req.AppId, opt(req.Email), req.ConnectionId, req.RedirectUri, opt(req.State))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"authorization_url": to})
}

// GetSAMLMetadata handles GET /saml/{connection_id}/metadata.
func (s *Server) GetSAMLMetadata(w http.ResponseWriter, r *http.Request, id api.ConnectionId) {
	md, err := s.deps.Service.SAMLMetadata(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_, _ = w.Write(md)
}

// SamlACS handles POST /saml/{connection_id}/acs.
func (s *Server) SamlACS(w http.ResponseWriter, r *http.Request, id api.ConnectionId) {
	if err := r.ParseForm(); err != nil {
		writeProblem(w, r, http.StatusBadRequest, "invalid_request", "The request body is not valid form data.")
		return
	}
	res, err := s.deps.Service.CompleteSSO(r.Context(), s.meta(r), id, r.PostForm.Get("SAMLResponse"), r.PostForm.Get("RelayState"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if res.Tokens != nil {
		// Browser apps only, as for social sign-in: the session arrives as
		// the refresh cookie and the page then refreshes for a token.
		s.setRefreshCookie(w, res.Tokens.RefreshToken, res.Tokens.RefreshExpiresAt)
	}
	w.Header().Set("Cache-Control", "no-store")
	// 303: the IdP posted; the browser continues with a GET.
	http.Redirect(w, r, res.RedirectURL, http.StatusSeeOther) //nolint:gosec // the app's exact-match redirect URI, fixed when sign-in began
}

func (s *Server) toSAMLConnection(c service.SAMLConnection) api.SAMLConnection {
	entity, acs, md := s.deps.Service.SAMLEndpoints(c.ID)
	return api.SAMLConnection{
		Id: c.ID, Name: c.Name, Domains: c.Domains, IdpEntityId: c.IdpEntityID, IdpSsoUrl: c.IdpSsoUrl,
		EmailAttribute: c.EmailAttribute, OrgId: c.OrgID, Enabled: c.Enabled,
		Enforce: &c.Enforce, GroupsAttribute: c.GroupsAttribute, GroupRoles: groupRolesOut(c.GroupRoles),
		DefaultRole: nilIfEmpty(c.DefaultRole),
		ScimEnabled: boolPtr(c.ScimTokenHash != nil), ScimBaseUrl: strPtrOf(s.deps.Service.SCIMBaseURL()),
		SpEntityId: entity, AcsUrl: acs, MetadataUrl: md, CreatedAt: c.CreatedAt, UpdatedAt: c.UpdatedAt,
		IdpCertificateFingerprints: &c.Fingerprints, IdpSloUrl: c.IdpSloUrl, IdpInitiatedAppId: c.IdpInitiatedAppID,
		IdpInitiatedRedirectUri: c.IdpInitiatedRedirectUri, SignRequests: &c.SignRequests, SpCertificate: c.SpCertificate,
		SloUrl: strPtrOf(entity + "/slo"),
	}
}

func samlInput(req api.SAMLConnectionInput) service.SAMLConnectionInput {
	in := service.SAMLConnectionInput{
		Name: req.Name, Domains: req.Domains, IDPEntityID: opt(req.IdpEntityId), IDPSSOURL: opt(req.IdpSsoUrl),
		IDPMetadataXML: opt(req.IdpMetadataXml), EmailAttribute: req.EmailAttribute, OrgID: req.OrgId,
		DefaultRole: req.DefaultRole, Enabled: req.Enabled,
	}
	if req.IdpCertificate != nil {
		in.IDPCertificate = *req.IdpCertificate
	}
	in.Enforce = req.Enforce != nil && *req.Enforce
	in.GroupsAttribute = req.GroupsAttribute
	in.IDPSLOURL, in.IDPInitiatedAppID, in.IDPInitiatedRedirectURI = req.IdpSloUrl, req.IdpInitiatedAppId, req.IdpInitiatedRedirectUri
	in.SignRequests = req.SignRequests != nil && *req.SignRequests
	if req.GroupRoles != nil {
		for _, gr := range *req.GroupRoles {
			in.GroupRoles = append(in.GroupRoles, service.GroupRole{Group: gr.Group, Role: gr.Role})
		}
	}
	return in
}

// AdminListSAMLConnections handles GET /v1/admin/sso/connections.
func (s *Server) AdminListSAMLConnections(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.admin(w, r, service.ScopeProvidersRead); !ok {
		return
	}
	conns, err := s.deps.Service.AdminListSAMLConnections(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := api.SAMLConnectionList{Data: make([]api.SAMLConnection, len(conns))}
	for i, c := range conns {
		out.Data[i] = s.toSAMLConnection(c)
	}
	writeJSON(w, http.StatusOK, out)
}

// AdminCreateSAMLConnection handles POST /v1/admin/sso/connections.
func (s *Server) AdminCreateSAMLConnection(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w, r, service.ScopeProvidersWrite)
	if !ok {
		return
	}
	var req api.SAMLConnectionInput
	if !s.decode(w, r, &req) {
		return
	}
	c, err := s.deps.Service.AdminCreateSAMLConnection(r.Context(), s.meta(r), a.Actor, samlInput(req))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, s.toSAMLConnection(c))
}

// AdminGetSAMLConnection handles GET /v1/admin/sso/connections/{connection_id}.
func (s *Server) AdminGetSAMLConnection(w http.ResponseWriter, r *http.Request, id api.ConnectionId) {
	if _, ok := s.admin(w, r, service.ScopeProvidersRead); !ok {
		return
	}
	c, err := s.deps.Service.AdminGetSAMLConnection(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, s.toSAMLConnection(c))
}

// AdminUpdateSAMLConnection handles PUT /v1/admin/sso/connections/{connection_id}.
func (s *Server) AdminUpdateSAMLConnection(w http.ResponseWriter, r *http.Request, id api.ConnectionId) {
	a, ok := s.admin(w, r, service.ScopeProvidersWrite)
	if !ok {
		return
	}
	var req api.SAMLConnectionInput
	if !s.decode(w, r, &req) {
		return
	}
	c, err := s.deps.Service.AdminUpdateSAMLConnection(r.Context(), s.meta(r), a.Actor, id, samlInput(req))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, s.toSAMLConnection(c))
}

// AdminDeleteSAMLConnection handles DELETE /v1/admin/sso/connections/{connection_id}.
func (s *Server) AdminDeleteSAMLConnection(w http.ResponseWriter, r *http.Request, id api.ConnectionId) {
	a, ok := s.admin(w, r, service.ScopeProvidersWrite)
	if !ok {
		return
	}
	if err := s.deps.Service.AdminDeleteSAMLConnection(r.Context(), s.meta(r), a.Actor, id); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func strPtrOf(v string) *string { return &v }

func groupRolesOut(in []service.GroupRole) *[]api.SAMLGroupRole {
	out := make([]api.SAMLGroupRole, len(in))
	for i, gr := range in {
		out[i] = api.SAMLGroupRole{Group: gr.Group, Role: gr.Role}
	}
	return &out
}

func nilIfEmpty(v string) *string {
	if v == "" {
		return nil
	}
	return &v
}

// SamlSLO handles POST /saml/{connection_id}/slo (IdP-initiated single
// logout, HTTP-POST binding).
func (s *Server) SamlSLO(w http.ResponseWriter, r *http.Request, id api.ConnectionId) {
	if err := r.ParseForm(); err != nil {
		writeProblem(w, r, http.StatusBadRequest, "invalid_request", "The request body is not valid form data.")
		return
	}
	res, err := s.deps.Service.CompleteSAMLLogout(r.Context(), s.meta(r), id, r.PostForm.Get("SAMLRequest"), r.PostForm.Get("RelayState"))
	var se *service.Error
	switch {
	case errors.As(err, &se):
		htmlPage(w, se.Status, "Sign-out problem", "This sign-out request can’t be used", se.Detail)
		return
	case err != nil:
		s.fail(w, r, err)
		return
	case res.PostURL == "":
		htmlPage(w, http.StatusOK, "Signed out", "You’re signed out", "You can close this page.")
		return
	}
	postForm(w, res.PostURL, map[string]string{"SAMLResponse": res.SAMLResponse, "RelayState": res.RelayState})
}

// autoSubmit posts the page's only form; its hash is allowed by the CSP.
const autoSubmit = `document.forms[0].submit()`

// postForm answers with a page that posts fields to target at once (the
// SAML HTTP-POST binding). Without script, a button does it.
func postForm(w http.ResponseWriter, target string, fields map[string]string) {
	sum := sha256.Sum256([]byte(autoSubmit))
	origin := target
	if u, err := url.Parse(target); err == nil {
		origin = u.Scheme + "://" + u.Host
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'; form-action "+origin)
	var b strings.Builder
	b.WriteString(`<!doctype html><meta charset="utf-8"><title>Signing out</title><body><form method="post" action="` + html.EscapeString(target) + `">`)
	for k, v := range fields {
		if v != "" {
			b.WriteString(`<input type="hidden" name="` + html.EscapeString(k) + `" value="` + html.EscapeString(v) + `">`)
		}
	}
	b.WriteString(`<noscript><button type="submit">Continue</button></noscript></form><script>` + autoSubmit + `</script></body>`)
	_, _ = w.Write([]byte(b.String()))
}
