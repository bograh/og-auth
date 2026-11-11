package service

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/google/uuid"

	"github.com/og-auth/og-auth/server/internal/db/dbgen"
)

// SCIMQuery is a list request: filter, sort and page (RFC 7644 §3.4.2).
type SCIMQuery struct {
	Filter     SCIMFilter
	SortBy     string // as sent, e.g. "userName" or "meta.created"
	Descending bool
	StartIndex int
	Count      int
}

func (q *SCIMQuery) clamp() {
	q.StartIndex = min(max(q.StartIndex, 1), 1_000_000)
	q.Count = min(max(q.Count, 0), 200)
}

var userSortColumns = map[string]string{
	"": "u.created_at", "username": "u.email", "emails": "u.email", "emails.value": "u.email",
	"displayname": "u.display_name", "name.formatted": "u.display_name",
	"meta.created": "u.created_at", "meta.lastmodified": "u.updated_at", "id": "u.id",
}

// SCIMSearchUsers lists the connection's users matching the query.
func (s *Service) SCIMSearchUsers(ctx context.Context, c *SCIMConn, q SCIMQuery) ([]SCIMUser, int, error) {
	q.clamp()
	col, ok := userSortColumns[normalizeFilterAttr(q.SortBy)]
	if !ok {
		return nil, 0, scimErr(400, "invalidValue", fmt.Sprintf("Can't sort users by %q.", truncate(q.SortBy, 64)))
	}
	args := []any{c.Conn.ProjectID, c.Domains}
	where, err := userFilterSQL(q.Filter, c.provider(), &args)
	if err != nil {
		return nil, 0, err
	}
	base := ` FROM users u WHERE u.project_id = $1 AND u.deleted_at IS NULL
	  AND split_part(u.email::text, '@', 2) = ANY ($2::text[]) AND COALESCE(` + where + `, FALSE)`
	var total int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*)`+base, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("service: count scim users: %w", err)
	}
	dir := "ASC"
	if q.Descending {
		dir = "DESC"
	}
	n := len(args)
	rows, err := s.Pool.Query(ctx, fmt.Sprintf(`SELECT u.id%s ORDER BY %s %s NULLS LAST, u.id %s LIMIT $%d OFFSET $%d`, base, col, dir, dir, n+1, n+2),
		append(args, q.Count, q.StartIndex-1)...)
	if err != nil {
		return nil, 0, fmt.Errorf("service: list scim users: %w", err)
	}
	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, 0, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("service: list scim users: %w", err)
	}
	out := make([]SCIMUser, 0, len(ids))
	for _, id := range ids {
		u, err := s.q.GetUser(ctx, dbgen.GetUserParams{ID: id, ProjectID: c.Conn.ProjectID})
		if err != nil {
			continue // deleted in between
		}
		out = append(out, s.scimUser(ctx, c, u))
	}
	return out, total, nil
}

// maxSCIMGroups bounds how many groups one connection's search scans.
const maxSCIMGroups = 10_000

// SCIMSearchGroups lists the connection's groups matching the query.
func (s *Service) SCIMSearchGroups(ctx context.Context, c *SCIMConn, q SCIMQuery, withMembers bool) ([]SCIMGroup, int, error) {
	q.clamp()
	sortBy := normalizeFilterAttr(q.SortBy)
	if !slices.Contains([]string{"", "displayname", "externalid", "meta.created", "meta.lastmodified", "id"}, sortBy) {
		return nil, 0, scimErr(400, "invalidValue", fmt.Sprintf("Can't sort groups by %q.", truncate(q.SortBy, 64)))
	}
	rows, err := s.q.ListSCIMGroups(ctx, dbgen.ListSCIMGroupsParams{ProjectID: c.Conn.ProjectID, ConnectionID: c.Conn.ID, Lim: maxSCIMGroups})
	if err != nil {
		return nil, 0, fmt.Errorf("service: list scim groups: %w", err)
	}
	// Members are only needed to filter on them, or to return them.
	needMembers := withMembers || filterMentions(q.Filter, "members")
	var matched []SCIMGroup
	for _, r := range rows {
		g, err := s.scimGroup(ctx, r, needMembers)
		if err != nil {
			return nil, 0, err
		}
		ok, err := matchGroup(q.Filter, g)
		if err != nil {
			return nil, 0, err
		}
		if ok {
			matched = append(matched, g)
		}
	}
	slices.SortStableFunc(matched, func(a, b SCIMGroup) int {
		var c int
		switch sortBy {
		case "displayname":
			c = strings.Compare(strings.ToLower(a.DisplayName), strings.ToLower(b.DisplayName))
		case "externalid":
			c = strings.Compare(a.ExternalID, b.ExternalID)
		case "meta.lastmodified":
			c = a.LastModified.Compare(b.LastModified)
		case "id":
			c = strings.Compare(a.ID.String(), b.ID.String())
		default:
			c = a.Created.Compare(b.Created)
		}
		if q.Descending {
			c = -c
		}
		return c
	})
	total := len(matched)
	from := min(q.StartIndex-1, total)
	page := matched[from:min(from+q.Count, total)]
	if !withMembers {
		for i := range page {
			page[i].Members = nil
		}
	}
	return page, total, nil
}

func filterMentions(f SCIMFilter, prefix string) bool {
	switch f := f.(type) {
	case scimAnd:
		return filterMentions(f.L, prefix) || filterMentions(f.R, prefix)
	case scimOr:
		return filterMentions(f.L, prefix) || filterMentions(f.R, prefix)
	case scimNot:
		return filterMentions(f.X, prefix)
	case scimCmp:
		return strings.HasPrefix(f.Attr, prefix)
	}
	return false
}
