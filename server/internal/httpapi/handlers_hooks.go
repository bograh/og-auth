package httpapi

import (
	"net/http"

	"github.com/og-auth/og-auth/server/internal/api"
	"github.com/og-auth/og-auth/server/internal/service"
)

// Synchronous hooks (EVT-5).

func toHook(h service.Hook) api.Hook {
	cache := int(h.CacheSeconds)
	return api.Hook{Kind: api.HookKind(h.Kind), AppId: h.AppID, Url: h.Url, TimeoutMs: int(h.TimeoutMs), FailOpen: h.FailOpen, Enabled: h.Enabled,
		CacheSeconds: &cache, UpdatedAt: h.UpdatedAt}
}

// AdminListHooks handles GET /v1/admin/hooks.
func (s *Server) AdminListHooks(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.admin(w, r, service.ScopeWebhooksRead); !ok {
		return
	}
	hooks, err := s.deps.Service.AdminListHooks(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := api.HookList{Data: make([]api.Hook, len(hooks))}
	for i, h := range hooks {
		out.Data[i] = toHook(h)
	}
	writeJSON(w, http.StatusOK, out)
}

// AdminSetHook handles PUT /v1/admin/hooks/{kind}.
func (s *Server) AdminSetHook(w http.ResponseWriter, r *http.Request, kind string, params api.AdminSetHookParams) {
	a, ok := s.admin(w, r, service.ScopeWebhooksWrite)
	if !ok {
		return
	}
	var req api.HookInput
	if !s.decode(w, r, &req) {
		return
	}
	in := service.HookInput{URL: req.Url, FailOpen: req.FailOpen, Enabled: req.Enabled, RotateSecret: req.RotateSecret != nil && *req.RotateSecret, AppID: params.AppId}
	if req.CacheSeconds != nil {
		c := int32(min(max(*req.CacheSeconds, -1), 1<<20)) // clamped; validated in the service
		in.CacheSeconds = &c
	}
	if req.TimeoutMs != nil {
		t := int32(min(max(*req.TimeoutMs, 0), 1<<20)) // clamped
		in.TimeoutMS = &t
	}
	hook, secret, err := s.deps.Service.AdminSetHook(r.Context(), s.meta(r), a.Actor, kind, in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := map[string]any{"hook": toHook(hook)}
	if secret != "" {
		out["secret"] = secret
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, out)
}

// AdminDeleteHook handles DELETE /v1/admin/hooks/{kind}.
func (s *Server) AdminDeleteHook(w http.ResponseWriter, r *http.Request, kind string, params api.AdminDeleteHookParams) {
	a, ok := s.admin(w, r, service.ScopeWebhooksWrite)
	if !ok {
		return
	}
	if err := s.deps.Service.AdminDeleteHook(r.Context(), s.meta(r), a.Actor, kind, params.AppId); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
