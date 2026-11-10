package httpapi

import (
	"net/http"

	openapi_types "github.com/oapi-codegen/runtime/types"

	"github.com/og-auth/og-auth/server/internal/api"
	"github.com/og-auth/og-auth/server/internal/service"
)

// AdminAnalytics handles GET /v1/admin/analytics (DASH-10).
func (s *Server) AdminAnalytics(w http.ResponseWriter, r *http.Request, params api.AdminAnalyticsParams) {
	if _, ok := s.admin(w, r, service.ScopeUsersRead); !ok {
		return
	}
	days := 30
	if params.Days != nil {
		days = *params.Days
	}
	a, err := s.deps.Service.AdminAnalytics(r.Context(), days)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var out api.Analytics
	out.Days = make([]struct {
		Date          openapi_types.Date `json:"date"`
		FailedSignIns int                `json:"failed_sign_ins"`
		SignIns       int                `json:"sign_ins"`
		SignUps       int                `json:"sign_ups"`
	}, len(a.Days))
	for i, d := range a.Days {
		out.Days[i].Date = openapi_types.Date{Time: d.Day}
		out.Days[i].SignUps, out.Days[i].SignIns, out.Days[i].FailedSignIns = int(d.SignUps), int(d.SignIns), int(d.FailedSignIns)
	}
	out.Totals.Users, out.Totals.MfaUsers = int(a.Users), int(a.MFAUsers)
	out.Totals.ActiveSessions, out.Totals.MonthlyActiveUsers = int(a.ActiveSessions), int(a.MonthlyActive)
	if a.Users > 0 {
		out.Totals.MfaAdoption = float32(a.MFAUsers) / float32(a.Users)
	}
	writeJSON(w, http.StatusOK, out)
}
