package service

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/og-auth/og-auth/server/internal/db/dbgen"
)

// Analytics (DASH-10, GAP-028) for the dashboard: per-day sign-ups, sign-ins
// and failed sign-ins in any time zone and optionally for one app, weekly
// retention cohorts, and current totals. Events are counted into their own
// table as they're audited, so the charts don't follow the audit log's
// retention; they are kept for AnalyticsRetention.

// AnalyticsRetention is how long analytics events and active days are kept.
const AnalyticsRetention = 400 * 24 * time.Hour

// AnalyticsDay is one day in the requested time zone.
type AnalyticsDay struct {
	Day                             time.Time
	SignUps, SignIns, FailedSignIns int64
}

// AnalyticsCohort is the users who signed up in one week, and how many of
// them were active in each week since (Active[0] is the sign-up week).
type AnalyticsCohort struct {
	Week   time.Time
	Users  int64
	Active []int64
}

// Analytics is the dashboard's analytics view of the current project.
type Analytics struct {
	TimeZone                                       string
	Days                                           []AnalyticsDay
	Cohorts                                        []AnalyticsCohort
	Users, MFAUsers, ActiveSessions, MonthlyActive int64
}

// AnalyticsQuery selects what AdminAnalytics returns.
type AnalyticsQuery struct {
	Days     int        // 1–90, today included
	TimeZone string     // IANA name; empty is UTC
	AppID    *uuid.UUID // only this app's sign-ups and sign-ins
	Weeks    int        // retention cohorts, 1–12
}

// AdminAnalytics returns the current project's analytics.
func (s *Service) AdminAnalytics(ctx context.Context, in AnalyticsQuery) (*Analytics, error) {
	project, err := projectOf(ctx)
	if err != nil {
		return nil, err
	}
	days := min(max(in.Days, 1), 90)
	weeks := min(max(in.Weeks, 1), 12)
	loc, tz, verr := s.analyticsZone(ctx, in.TimeZone)
	if verr != nil {
		return nil, verr
	}
	if in.AppID != nil {
		if _, err := s.q.GetProjectApp(ctx, dbgen.GetProjectAppParams{ID: *in.AppID, ProjectID: project}); notFound(err) {
			return nil, validationError(FieldError{Field: "app_id", Message: "No such app in this project."})
		} else if err != nil {
			return nil, fmt.Errorf("service: load app: %w", err)
		}
	}
	now := s.now()
	local := now.In(loc)
	first := time.Date(local.Year(), local.Month(), local.Day()-(days-1), 0, 0, 0, 0, loc)
	rows, err := s.q.AnalyticsDaily(ctx, dbgen.AnalyticsDailyParams{
		ProjectID: project, Tz: tz, AppID: in.AppID, Since: first, Until: now,
		FirstDay: pgtype.Date{Time: dateOnly(first), Valid: true}, LastDay: pgtype.Date{Time: dateOnly(local), Valid: true},
	})
	if err != nil {
		return nil, fmt.Errorf("service: daily analytics: %w", err)
	}
	out := &Analytics{TimeZone: tz, Days: make([]AnalyticsDay, len(rows))}
	for i, r := range rows {
		out.Days[i] = AnalyticsDay{Day: r.Day.Time, SignUps: r.SignUps, SignIns: r.SignIns, FailedSignIns: r.FailedSignIns}
	}

	// Cohorts start on Mondays (ISO weeks) in the time zone.
	monday := time.Date(local.Year(), local.Month(), local.Day()-(int(local.Weekday())+6)%7, 0, 0, 0, 0, loc)
	since := monday.AddDate(0, 0, -7*(weeks-1))
	cohorts, err := s.q.AnalyticsRetention(ctx, dbgen.AnalyticsRetentionParams{ProjectID: project, Tz: tz, Since: since, LastOffset: int32(weeks - 1)})
	if err != nil {
		return nil, fmt.Errorf("service: retention: %w", err)
	}
	// Every week gets a cohort, empty or not; weeks still to come are left out.
	type key struct {
		week   time.Time
		offset int
	}
	found := map[key]dbgen.AnalyticsRetentionRow{}
	for _, r := range cohorts {
		found[key{r.Week.Time, int(r.WeekOffset)}] = r
	}
	start := dateOnly(since)
	for k := range weeks {
		week := start.AddDate(0, 0, 7*k)
		c := AnalyticsCohort{Week: week, Active: make([]int64, weeks-k)}
		for o := range c.Active {
			if r, ok := found[key{week, o}]; ok {
				c.Users, c.Active[o] = r.Users, r.Active
			}
		}
		out.Cohorts = append(out.Cohorts, c)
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

// analyticsZone checks a time zone name against both Go's and Postgres's
// zone databases.
func (s *Service) analyticsZone(ctx context.Context, name string) (*time.Location, string, *Error) {
	if name == "" || name == "UTC" {
		return time.UTC, "UTC", nil
	}
	bad := validationError(FieldError{Field: "tz", Message: "Use an IANA time zone name, such as Europe/Berlin."})
	if len(name) > 64 || name == "Local" || strings.ContainsAny(name, " ,") {
		return nil, "", bad
	}
	loc, err := time.LoadLocation(name)
	if err != nil {
		return nil, "", bad
	}
	if _, err := s.q.CheckTimeZone(ctx, name); err != nil {
		return nil, "", bad
	}
	return loc, name, nil
}

func dateOnly(t time.Time) time.Time {
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
}

// --- recording ------------------------------------------------------------

// recordAnalytics counts an audited event that the charts show. It runs
// after the audit write, outside any transaction.
func (s *Service) recordAnalytics(ctx context.Context, project uuid.UUID, e auditEntry, at time.Time) {
	var kind string
	switch {
	case e.Action == "user.created" && e.Result == resultSuccess:
		kind = "sign_up"
	case e.Action == "session.created" && e.Result == resultSuccess:
		kind = "sign_in"
	case strings.HasPrefix(e.Action, "signin.") && e.Result == resultFailure:
		kind = "sign_in_failed"
	default:
		return
	}
	app := analyticsApp(ctx, e.Details)
	if err := s.q.InsertAnalyticsEvent(ctx, dbgen.InsertAnalyticsEventParams{ProjectID: project, AppID: app, Kind: kind, At: at}); err != nil {
		s.Logger.WarnContext(ctx, "analytics write failed", "kind", kind, "err", err)
	}
	if kind == "sign_in" && e.Actor.Type == "user" {
		if user, err := uuid.Parse(e.Actor.ID); err == nil {
			s.markActive(ctx, project, user, at)
		}
	}
}

// markActive records that a user was active on at's (UTC) day.
func (s *Service) markActive(ctx context.Context, project, user uuid.UUID, at time.Time) {
	day := pgtype.Date{Time: dateOnly(at.UTC()), Valid: true}
	if err := s.q.MarkUserActive(ctx, dbgen.MarkUserActiveParams{ProjectID: project, UserID: user, Day: day}); err != nil {
		s.Logger.WarnContext(ctx, "analytics write failed", "kind", "active", "err", err)
	}
}

func analyticsApp(ctx context.Context, details map[string]any) *uuid.UUID {
	switch v := details["app_id"].(type) {
	case uuid.UUID:
		return &v
	case *uuid.UUID:
		if v != nil {
			return v
		}
	case string:
		if id, err := uuid.Parse(v); err == nil {
			return &id
		}
	}
	if id, ok := ctx.Value(appKey{}).(uuid.UUID); ok {
		return &id
	}
	return nil
}

type appKey struct{}

// withApp notes the app a request is for, for analytics.
func withApp(ctx context.Context, id uuid.UUID) context.Context {
	return context.WithValue(ctx, appKey{}, id)
}
