package service

import (
	"context"
	"fmt"
	"time"

	"github.com/og-auth/og-auth/server/internal/db/dbgen"
)

// Basic analytics (DASH-10) for the dashboard: per-day sign-ups, sign-ins
// and failed sign-ins, plus current totals. Sign-ins come from the audit log
// (session.created; failures are signin.* with result failure), so they
// follow its retention.

// AnalyticsDay is one UTC day.
type AnalyticsDay struct {
	Day                             time.Time
	SignUps, SignIns, FailedSignIns int64
}

// Analytics is the dashboard's analytics view of the current project.
type Analytics struct {
	Days                                           []AnalyticsDay
	Users, MFAUsers, ActiveSessions, MonthlyActive int64
}

// AdminAnalytics returns the last days days (1–90), today included.
func (s *Service) AdminAnalytics(ctx context.Context, days int) (*Analytics, error) {
	project, err := projectOf(ctx)
	if err != nil {
		return nil, err
	}
	days = min(max(days, 1), 90)
	now := s.now()
	since := now.AddDate(0, 0, -(days - 1))
	rows, err := s.q.AnalyticsDaily(ctx, dbgen.AnalyticsDailyParams{ProjectID: project, Since: since, Until: now})
	if err != nil {
		return nil, fmt.Errorf("service: daily analytics: %w", err)
	}
	out := &Analytics{Days: make([]AnalyticsDay, len(rows))}
	for i, r := range rows {
		out.Days[i] = AnalyticsDay{Day: r.Day, SignUps: r.SignUps, SignIns: r.SignIns, FailedSignIns: r.FailedSignIns}
	}
	if out.Users, err = s.q.CountLiveUsers(ctx, project); err != nil {
		return nil, fmt.Errorf("service: count users: %w", err)
	}
	if out.MFAUsers, err = s.q.CountMFAUsers(ctx, project); err != nil {
		return nil, fmt.Errorf("service: count mfa users: %w", err)
	}
	if out.ActiveSessions, err = s.q.CountActiveSessions(ctx, dbgen.CountActiveSessionsParams{ProjectID: project, Now: now}); err != nil {
		return nil, fmt.Errorf("service: count sessions: %w", err)
	}
	if out.MonthlyActive, err = s.q.CountActiveUsersSince(ctx, dbgen.CountActiveUsersSinceParams{ProjectID: project, Since: now.AddDate(0, 0, -30)}); err != nil {
		return nil, fmt.Errorf("service: count active users: %w", err)
	}
	return out, nil
}
