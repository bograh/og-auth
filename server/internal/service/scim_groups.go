package service

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/og-auth/og-auth/server/internal/db/dbgen"
)

// SCIM Groups (RFC 7644). A connection's IdP pushes its groups and their
// members. With group mappings on the connection (group_roles), members'
// roles in its organization follow their SCIM groups, which then take
// precedence over the groups in SAML assertions.

var errSCIMGroupNotFound = scimErr(http.StatusNotFound, "", "No such group.")

// SCIMGroup is a group as SCIM shows it.
type SCIMGroup struct {
	ID                      uuid.UUID
	DisplayName, ExternalID string
	Members                 []SCIMMember
	Created, LastModified   time.Time
}

// SCIMMember is a group member: a user ID and email.
type SCIMMember struct {
	ID    uuid.UUID
	Email string
}

// SCIMGroupInput creates or replaces a group.
type SCIMGroupInput struct {
	DisplayName, ExternalID string
	Members                 []uuid.UUID
}

func (s *Service) scimGroup(ctx context.Context, g dbgen.ScimGroup, withMembers bool) (SCIMGroup, error) {
	out := SCIMGroup{ID: g.ID, DisplayName: g.DisplayName, Created: g.CreatedAt, LastModified: g.UpdatedAt, Members: []SCIMMember{}}
	if g.ExternalID != nil {
		out.ExternalID = *g.ExternalID
	}
	if withMembers {
		rows, err := s.q.ListSCIMGroupMembers(ctx, dbgen.ListSCIMGroupMembersParams{ProjectID: g.ProjectID, GroupID: g.ID})
		if err != nil {
			return SCIMGroup{}, fmt.Errorf("service: list group members: %w", err)
		}
		for _, m := range rows {
			out.Members = append(out.Members, SCIMMember{ID: m.ID, Email: m.Email})
		}
	}
	return out, nil
}

func checkSCIMGroupInput(in *SCIMGroupInput) error {
	in.DisplayName, in.ExternalID = strings.TrimSpace(in.DisplayName), strings.TrimSpace(in.ExternalID)
	if in.DisplayName == "" || len(in.DisplayName) > 256 || len(in.ExternalID) > 256 {
		return scimErr(http.StatusBadRequest, "invalidValue", "displayName is required and at most 256 characters.")
	}
	if len(in.Members) > 10_000 {
		return scimErr(http.StatusBadRequest, "tooMany", "At most 10000 members per request.")
	}
	return nil
}

// SCIMListGroups lists the connection's groups, optionally filtered by an
// exact displayName or externalId.
func (s *Service) SCIMListGroups(ctx context.Context, c *SCIMConn, displayName, externalID *string, startIndex, count int, withMembers bool) ([]SCIMGroup, int, error) {
	startIndex = min(max(startIndex, 1), 1_000_000)
	count = min(max(count, 0), 200)
	p := c.Conn.ProjectID
	total, err := s.q.CountSCIMGroups(ctx, dbgen.CountSCIMGroupsParams{ProjectID: p, ConnectionID: c.Conn.ID, DisplayName: displayName, ExternalID: externalID})
	if err != nil {
		return nil, 0, fmt.Errorf("service: count scim groups: %w", err)
	}
	rows, err := s.q.ListSCIMGroups(ctx, dbgen.ListSCIMGroupsParams{ProjectID: p, ConnectionID: c.Conn.ID, DisplayName: displayName,
		ExternalID: externalID, Lim: int32(count), Off: int32(startIndex - 1)}) // both clamped above
	if err != nil {
		return nil, 0, fmt.Errorf("service: list scim groups: %w", err)
	}
	out := make([]SCIMGroup, len(rows))
	for i, g := range rows {
		if out[i], err = s.scimGroup(ctx, g, withMembers); err != nil {
			return nil, 0, err
		}
	}
	return out, int(total), nil
}

func (s *Service) loadSCIMGroup(ctx context.Context, q *dbgen.Queries, c *SCIMConn, id uuid.UUID) (dbgen.ScimGroup, error) {
	g, err := q.GetSCIMGroup(ctx, dbgen.GetSCIMGroupParams{ID: id, ProjectID: c.Conn.ProjectID, ConnectionID: c.Conn.ID})
	if notFound(err) {
		return dbgen.ScimGroup{}, errSCIMGroupNotFound
	} else if err != nil {
		return dbgen.ScimGroup{}, fmt.Errorf("service: load scim group: %w", err)
	}
	return g, nil
}

// SCIMGetGroup returns one of the connection's groups with its members.
func (s *Service) SCIMGetGroup(ctx context.Context, c *SCIMConn, id uuid.UUID) (SCIMGroup, error) {
	g, err := s.loadSCIMGroup(ctx, s.q, c, id)
	if err != nil {
		return SCIMGroup{}, err
	}
	return s.scimGroup(ctx, g, true)
}

// SCIMCreateGroup stores a group pushed by the IdP.
func (s *Service) SCIMCreateGroup(ctx context.Context, meta RequestMeta, c *SCIMConn, in SCIMGroupInput) (SCIMGroup, error) {
	if err := checkSCIMGroupInput(&in); err != nil {
		return SCIMGroup{}, err
	}
	var g dbgen.ScimGroup
	err := s.inTx(ctx, func(t *txScope) (err error) {
		g, err = t.q.CreateSCIMGroup(ctx, dbgen.CreateSCIMGroupParams{ID: newID(), ProjectID: c.Conn.ProjectID, ConnectionID: c.Conn.ID,
			DisplayName: in.DisplayName, ExternalID: strPtr(in.ExternalID), Now: s.now()})
		if isUniqueViolation(err) {
			return scimErr(http.StatusConflict, "uniqueness", "A group with this displayName exists.")
		} else if err != nil {
			return fmt.Errorf("service: create scim group: %w", err)
		}
		return s.changeSCIMMembers(ctx, t, c, g, in.Members, nil, false)
	})
	if err != nil {
		return SCIMGroup{}, err
	}
	s.audit(ctx, meta, auditEntry{Actor: c.actor(), Action: "scim.group_created", TargetType: "scim_group", TargetID: g.ID.String(),
		Details: map[string]any{"connection_id": c.Conn.ID, "members": len(in.Members)}})
	return s.scimGroup(ctx, g, true)
}

// SCIMReplaceGroup replaces a group's name and members.
func (s *Service) SCIMReplaceGroup(ctx context.Context, meta RequestMeta, c *SCIMConn, id uuid.UUID, in SCIMGroupInput) (SCIMGroup, error) {
	if err := checkSCIMGroupInput(&in); err != nil {
		return SCIMGroup{}, err
	}
	var g dbgen.ScimGroup
	err := s.inTx(ctx, func(t *txScope) error {
		if _, err := s.loadSCIMGroup(ctx, t.q, c, id); err != nil {
			return err
		}
		var err error
		if g, err = s.renameSCIMGroup(ctx, t, c, id, in.DisplayName, strPtr(in.ExternalID)); err != nil {
			return err
		}
		return s.changeSCIMMembers(ctx, t, c, g, in.Members, nil, true)
	})
	if err != nil {
		return SCIMGroup{}, err
	}
	s.audit(ctx, meta, auditEntry{Actor: c.actor(), Action: "scim.group_updated", TargetType: "scim_group", TargetID: id.String(),
		Details: map[string]any{"connection_id": c.Conn.ID}})
	return s.scimGroup(ctx, g, true)
}

func (s *Service) renameSCIMGroup(ctx context.Context, t *txScope, c *SCIMConn, id uuid.UUID, name string, externalID *string) (dbgen.ScimGroup, error) {
	g, err := t.q.UpdateSCIMGroup(ctx, dbgen.UpdateSCIMGroupParams{ID: id, ProjectID: c.Conn.ProjectID, ConnectionID: c.Conn.ID,
		DisplayName: name, ExternalID: externalID, Now: s.now()})
	if isUniqueViolation(err) {
		return dbgen.ScimGroup{}, scimErr(http.StatusConflict, "uniqueness", "A group with this displayName exists.")
	} else if err != nil {
		return dbgen.ScimGroup{}, fmt.Errorf("service: update scim group: %w", err)
	}
	return g, nil
}

// memberFilter is the path IdPs use to remove one member:
// members[value eq "<id>"].
var memberFilter = regexp.MustCompile(`(?i)^members\[\s*value\s+eq\s+"([^"]+)"\s*\]$`)

// SCIMPatchGroup applies add/remove/replace operations to a group.
func (s *Service) SCIMPatchGroup(ctx context.Context, meta RequestMeta, c *SCIMConn, id uuid.UUID, ops []SCIMPatchOp) (SCIMGroup, error) {
	var g dbgen.ScimGroup
	err := s.inTx(ctx, func(t *txScope) error {
		var err error
		if g, err = s.loadSCIMGroup(ctx, t.q, c, id); err != nil {
			return err
		}
		for _, op := range ops {
			kind := strings.ToLower(op.Op)
			if kind != "add" && kind != "remove" && kind != "replace" {
				return scimErr(http.StatusBadRequest, "invalidSyntax", "op must be add, replace or remove.")
			}
			path := strings.TrimSpace(op.Path)
			if m := memberFilter.FindStringSubmatch(path); m != nil && kind == "remove" {
				uid, err := uuid.Parse(m[1])
				if err != nil {
					return scimErr(http.StatusBadRequest, "invalidValue", "Member values are user IDs.")
				}
				if err := s.changeSCIMMembers(ctx, t, c, g, nil, []uuid.UUID{uid}, false); err != nil {
					return err
				}
				continue
			}
			attrs := map[string]json.RawMessage{}
			if path != "" {
				attrs[path] = op.Value
			} else if json.Unmarshal(op.Value, &attrs) != nil {
				return scimErr(http.StatusBadRequest, "invalidSyntax", "Without a path, value must be an object.")
			}
			for k, v := range attrs {
				switch strings.ToLower(k) {
				case "members":
					ids, err := memberIDs(v)
					if err != nil {
						return err
					}
					switch kind {
					case "add":
						err = s.changeSCIMMembers(ctx, t, c, g, ids, nil, false)
					case "remove":
						if len(v) == 0 || string(v) == "null" { // remove all
							err = s.changeSCIMMembers(ctx, t, c, g, nil, nil, true)
						} else {
							err = s.changeSCIMMembers(ctx, t, c, g, nil, ids, false)
						}
					default:
						err = s.changeSCIMMembers(ctx, t, c, g, ids, nil, true)
					}
					if err != nil {
						return err
					}
				case "displayname":
					if kind == "remove" {
						return scimErr(http.StatusBadRequest, "mutability", "displayName is required.")
					}
					name := scimString(v)
					if name == "" || len(name) > 256 {
						return scimErr(http.StatusBadRequest, "invalidValue", "displayName is required and at most 256 characters.")
					}
					if g, err = s.renameSCIMGroup(ctx, t, c, id, name, g.ExternalID); err != nil {
						return err
					}
					// A rename changes which mappings apply to the members.
					if err := s.resyncSCIMGroup(ctx, t, c, g); err != nil {
						return err
					}
				case "externalid":
					ext := strPtr(scimString(v))
					if kind == "remove" {
						ext = nil
					}
					if g, err = s.renameSCIMGroup(ctx, t, c, id, g.DisplayName, ext); err != nil {
						return err
					}
				}
			}
		}
		return t.q.TouchSCIMGroup(ctx, dbgen.TouchSCIMGroupParams{ID: id, ProjectID: c.Conn.ProjectID, Now: s.now()})
	})
	if err != nil {
		return SCIMGroup{}, err
	}
	s.audit(ctx, meta, auditEntry{Actor: c.actor(), Action: "scim.group_updated", TargetType: "scim_group", TargetID: id.String(),
		Details: map[string]any{"connection_id": c.Conn.ID}})
	if g, err = s.loadSCIMGroup(ctx, s.q, c, id); err != nil {
		return SCIMGroup{}, err
	}
	return s.scimGroup(ctx, g, true)
}

// memberIDs reads [{"value": "<user id>"}, ...] or a single such object.
func memberIDs(v json.RawMessage) ([]uuid.UUID, error) {
	var list []struct {
		Value string `json:"value"`
	}
	if json.Unmarshal(v, &list) != nil {
		var one struct {
			Value string `json:"value"`
		}
		if json.Unmarshal(v, &one) != nil {
			return nil, scimErr(http.StatusBadRequest, "invalidValue", `members must be a list of {"value": "<user id>"}.`)
		}
		list = append(list, one)
	}
	out := make([]uuid.UUID, 0, len(list))
	for _, m := range list {
		id, err := uuid.Parse(m.Value)
		if err != nil {
			return nil, scimErr(http.StatusBadRequest, "invalidValue", "Member values are user IDs.")
		}
		out = append(out, id)
	}
	return out, nil
}

// SCIMDeleteGroup deletes a group; its members' roles are synced without it.
func (s *Service) SCIMDeleteGroup(ctx context.Context, meta RequestMeta, c *SCIMConn, id uuid.UUID) error {
	err := s.inTx(ctx, func(t *txScope) error {
		g, err := s.loadSCIMGroup(ctx, t.q, c, id)
		if err != nil {
			return err
		}
		if err := s.changeSCIMMembers(ctx, t, c, g, nil, nil, true); err != nil {
			return err
		}
		_, err = t.q.DeleteSCIMGroup(ctx, dbgen.DeleteSCIMGroupParams{ID: id, ProjectID: c.Conn.ProjectID, ConnectionID: c.Conn.ID})
		if err != nil {
			return fmt.Errorf("service: delete scim group: %w", err)
		}
		// Synced again now the group is gone: with no SCIM groups left the
		// connection falls back to assertion groups at the next sign-in.
		return nil
	})
	if err != nil {
		return err
	}
	s.audit(ctx, meta, auditEntry{Actor: c.actor(), Action: "scim.group_deleted", TargetType: "scim_group", TargetID: id.String(),
		Details: map[string]any{"connection_id": c.Conn.ID}})
	return nil
}

// changeSCIMMembers adds and removes members (with replace, replacing them
// all by add) and syncs the roles of everyone affected. Only users the
// connection manages can be members.
func (s *Service) changeSCIMMembers(ctx context.Context, t *txScope, c *SCIMConn, g dbgen.ScimGroup, add, remove []uuid.UUID, replace bool) error {
	p := c.Conn.ProjectID
	affected := map[uuid.UUID]bool{}
	if replace {
		ids, err := t.q.ClearSCIMGroupMembers(ctx, dbgen.ClearSCIMGroupMembersParams{ProjectID: p, GroupID: g.ID})
		if err != nil {
			return fmt.Errorf("service: clear group members: %w", err)
		}
		for _, id := range ids {
			affected[id] = true
		}
	}
	for _, id := range add {
		u, err := t.q.GetUser(ctx, dbgen.GetUserParams{ID: id, ProjectID: p})
		if err != nil || u.DeletedAt != nil || !c.owns(u.Email) {
			return scimErr(http.StatusBadRequest, "invalidValue", fmt.Sprintf("No user %s for this connection.", id))
		}
		if err := t.q.AddSCIMGroupMember(ctx, dbgen.AddSCIMGroupMemberParams{ProjectID: p, GroupID: g.ID, UserID: id}); err != nil {
			return fmt.Errorf("service: add group member: %w", err)
		}
		affected[id] = true
	}
	for _, id := range remove {
		if err := t.q.RemoveSCIMGroupMember(ctx, dbgen.RemoveSCIMGroupMemberParams{ProjectID: p, GroupID: g.ID, UserID: id}); err != nil {
			return fmt.Errorf("service: remove group member: %w", err)
		}
		affected[id] = true
	}
	return s.syncSCIMRoles(ctx, t, c, slices.Collect(maps.Keys(affected)))
}

func (s *Service) resyncSCIMGroup(ctx context.Context, t *txScope, c *SCIMConn, g dbgen.ScimGroup) error {
	rows, err := t.q.ListSCIMGroupMembers(ctx, dbgen.ListSCIMGroupMembersParams{ProjectID: g.ProjectID, GroupID: g.ID})
	if err != nil {
		return fmt.Errorf("service: list group members: %w", err)
	}
	ids := make([]uuid.UUID, len(rows))
	for i, r := range rows {
		ids[i] = r.ID
	}
	return s.syncSCIMRoles(ctx, t, c, ids)
}

// syncSCIMRoles recomputes the organization role of each user from their
// SCIM groups, when the connection maps groups to roles.
func (s *Service) syncSCIMRoles(ctx context.Context, t *txScope, c *SCIMConn, users []uuid.UUID) error {
	if c.Conn.OrgID == nil || c.Conn.GroupsAttribute == nil || len(groupRoles(c.Conn.GroupRoles)) == 0 {
		return nil
	}
	now := s.now()
	for _, id := range users {
		names, err := t.q.UserSCIMGroupNames(ctx, dbgen.UserSCIMGroupNamesParams{ProjectID: c.Conn.ProjectID, UserID: id, ConnectionID: c.Conn.ID})
		if err != nil {
			return fmt.Errorf("service: load user groups: %w", err)
		}
		if err := s.syncSAMLMembership(ctx, t, c.Conn, id, names, now); err != nil {
			return err
		}
	}
	return nil
}
