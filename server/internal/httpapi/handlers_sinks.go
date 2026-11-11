package httpapi

import (
	"encoding/json"
	"net/http"

	openapi_types "github.com/oapi-codegen/runtime/types"

	"github.com/og-auth/og-auth/server/internal/api"
	"github.com/og-auth/og-auth/server/internal/db/dbgen"
	"github.com/og-auth/og-auth/server/internal/service"
	"github.com/og-auth/og-auth/server/internal/siem"
)

// SIEM sinks (AUD-4).

func toAuditSink(s dbgen.AuditSink) api.AuditSink {
	var cfg map[string]any
	_ = json.Unmarshal(s.Config, &cfg)
	return api.AuditSink{
		Id: s.ID, Name: s.Name, Kind: api.AuditSinkKind(s.Kind), Config: cfg, Enabled: s.Enabled,
		Cursor: s.CursorOccurredAt, LastSuccessAt: s.LastSuccessAt, LastError: s.LastError, CreatedAt: s.CreatedAt,
	}
}

// AdminListAuditSinks handles GET /v1/admin/audit-sinks.
func (s *Server) AdminListAuditSinks(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.admin(w, r, service.ScopeAuditStream); !ok {
		return
	}
	sinks, err := s.deps.Service.AdminListAuditSinks(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := api.AuditSinkList{Data: make([]api.AuditSink, len(sinks))}
	for i, k := range sinks {
		out.Data[i] = toAuditSink(k)
	}
	writeJSON(w, http.StatusOK, out)
}

// AdminCreateAuditSink handles POST /v1/admin/audit-sinks.
func (s *Server) AdminCreateAuditSink(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w, r, service.ScopeAuditStream)
	if !ok {
		return
	}
	var req api.AuditSinkInput
	if !s.decode(w, r, &req) {
		return
	}
	in := service.AuditSinkInput{
		Name: req.Name, Kind: string(req.Kind), HTTP: siem.HTTPConfig{URL: opt(req.Url)},
		S3: siem.S3Config{Endpoint: opt(req.Endpoint), Region: opt(req.Region), Bucket: opt(req.Bucket), Prefix: opt(req.Prefix),
			AccessKeyID: opt(req.AccessKeyId)},
		SecretAccessKey: opt(req.SecretAccessKey), FromBeginning: req.FromBeginning != nil && *req.FromBeginning,
		Splunk:  siem.SplunkConfig{URL: opt(req.Url), Index: opt(req.Index)},
		Datadog: siem.DatadogConfig{Site: opt(req.Site)},
		Token:   opt(req.Token),
	}
	sink, secret, err := s.deps.Service.AdminCreateAuditSink(r.Context(), s.meta(r), a.Actor, in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := map[string]any{"sink": toAuditSink(sink)}
	if secret != "" {
		out["secret"] = secret
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, out)
}

// AdminUpdateAuditSink handles PATCH /v1/admin/audit-sinks/{sink_id}.
func (s *Server) AdminUpdateAuditSink(w http.ResponseWriter, r *http.Request, id openapi_types.UUID) {
	a, ok := s.admin(w, r, service.ScopeAuditStream)
	if !ok {
		return
	}
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	if req.Enabled == nil {
		s.fail(w, r, errBadBody)
		return
	}
	sink, err := s.deps.Service.AdminSetAuditSinkEnabled(r.Context(), s.meta(r), a.Actor, id, *req.Enabled)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toAuditSink(sink))
}

// AdminDeleteAuditSink handles DELETE /v1/admin/audit-sinks/{sink_id}.
func (s *Server) AdminDeleteAuditSink(w http.ResponseWriter, r *http.Request, id openapi_types.UUID) {
	a, ok := s.admin(w, r, service.ScopeAuditStream)
	if !ok {
		return
	}
	if err := s.deps.Service.AdminDeleteAuditSink(r.Context(), s.meta(r), a.Actor, id); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
