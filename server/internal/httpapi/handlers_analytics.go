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
	q := service.AnalyticsQuery{Days: 30, Weeks: 8, AppID: params.AppId}
	if params.Days != nil {
		q.Days = *params.Days
	}
	if params.Weeks != nil {
		q.Weeks = *params.Weeks
	}
	if params.Tz != nil {
		q.TimeZone = *params.Tz
	}
	a, err := s.deps.Service.AdminAnalytics(r.Context(), q)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := api.Analytics{Tz: a.TimeZone}
	for _, d := range a.Days {
		out.Days = append(out.Days, struct {
			Date          openapi_types.Date `json:"date"`
			FailedSignIns int                `json:"failed_sign_ins"`
			SignIns       int                `json:"sign_ins"`
			SignUps       int                `json:"sign_ups"`
		}{Date: openapi_types.Date{Time: d.Day}, SignUps: int(d.SignUps), SignIns: int(d.SignIns), FailedSignIns: int(d.FailedSignIns)})
	}
	out.Cohorts = make([]struct {
		Active []int              `json:"active"`
		Users  int                `json:"users"`
		Week   openapi_types.Date `json:"week"`
	}, len(a.Cohorts))
	for i, c := range a.Cohorts {
		out.Cohorts[i].Week, out.Cohorts[i].Users = openapi_types.Date{Time: c.Week}, int(c.Users)
		out.Cohorts[i].Active = make([]int, len(c.Active))
		for k, n := range c.Active {
			out.Cohorts[i].Active[k] = int(n)
		}
	}
	out.Totals.Users, out.Totals.MfaUsers = int(a.Users), int(a.MFAUsers)
	out.Totals.ActiveSessions, out.Totals.MonthlyActiveUsers = int(a.ActiveSessions), int(a.MonthlyActive)
	if a.Users > 0 {
		out.Totals.MfaAdoption = float32(a.MFAUsers) / float32(a.Users)
	}
	writeJSON(w, http.StatusOK, out)
}
