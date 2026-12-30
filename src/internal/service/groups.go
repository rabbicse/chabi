package service

// A group is a set of users of one tenant who all have the group's roles. The
// limits on groups are the store's, which holds them atomically.

import (
	"context"
	"errors"
	"slices"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store"
)

var errGroupNameTaken = domain.E(domain.KindConflict, "name_taken", "a group with this name already exists")

func validateGroupName(name string) error {
	if !nameRe.MatchString(name) {
		return domain.Invalid("name", "must be 1-100 letters, digits, ':', '_', '.' or '-'")
	}
	return nil
}

func (s *Service) CreateGroup(ctx context.Context, tenantID, name, description string, m Meta) (*domain.Group, error) {
	if err := validateGroupName(name); err != nil {
		return nil, err
	}
	description, err := validateText("description", description, 500)
	if err != nil {
		return nil, err
	}
	now := s.now()
	g := &domain.Group{ID: security.NewID(), TenantID: tenantID, Name: name, Description: description, CreatedAt: now, UpdatedAt: now}
	if err := s.store.CreateGroup(ctx, g); err != nil {
		if errors.Is(err, domain.ErrConflict) {
			return nil, errGroupNameTaken
		}
		return nil, err
	}
	s.audit(ctx, tenantID, "group.created", m, g.ID, map[string]string{"name": g.Name})
	return g, nil
}

func (s *Service) GetGroup(ctx context.Context, tenantID, id string) (*domain.Group, error) {
	return s.store.GetGroup(ctx, tenantID, id)
}

func (s *Service) ListGroups(ctx context.Context, tenantID string, req PageRequest) ([]*domain.Group, PageInfo, error) {
	return listPage(req, listScope("groups", tenantID), func(g *domain.Group) store.Cursor { return store.Cursor{CreatedAt: g.CreatedAt, ID: g.ID} },
		func(p store.Page) ([]*domain.Group, int, error) { return s.store.ListGroups(ctx, tenantID, p) })
}

// ListGroupMembers lists the group's users, newest user first.
func (s *Service) ListGroupMembers(ctx context.Context, tenantID, groupID string, req PageRequest) ([]*AdminUserView, PageInfo, error) {
	if _, err := s.store.GetGroup(ctx, tenantID, groupID); err != nil {
		return nil, PageInfo{}, err
	}
	us, info, err := listPage(req, listScope("group_members", tenantID, groupID), func(u *domain.User) store.Cursor { return store.Cursor{CreatedAt: u.CreatedAt, ID: u.ID} },
		func(p store.Page) ([]*domain.User, int, error) {
			return s.store.ListGroupMembers(ctx, tenantID, groupID, p)
		})
	if err != nil {
		return nil, PageInfo{}, err
	}
	views, err := s.adminUserViews(ctx, tenantID, us)
	if err != nil {
		return nil, PageInfo{}, err
	}
	return views, info, nil
}

// UpdateGroup changes the name and the description; nil leaves one as it is.
func (s *Service) UpdateGroup(ctx context.Context, tenantID, id string, name, description *string, m Meta) (*domain.Group, error) {
	var g *domain.Group
	err := writeCAS(m.IfMatch != "", func() (err error) {
		if g, err = s.store.GetGroup(ctx, tenantID, id); err != nil {
			return err
		}
		if err := checkIfMatch(m.IfMatch, g); err != nil {
			return err
		}
		read := g.UpdatedAt
		if name != nil {
			if err := validateGroupName(*name); err != nil {
				return err
			}
			g.Name = *name
		}
		if description != nil {
			if g.Description, err = validateText("description", *description, 500); err != nil {
				return err
			}
		}
		g.UpdatedAt = s.touch(read)
		err = s.store.UpdateGroup(ctx, g, read)
		if errors.Is(err, domain.ErrConflict) {
			return errGroupNameTaken
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	s.audit(ctx, tenantID, "group.updated", m, g.ID, map[string]string{"name": g.Name})
	return g, nil
}

func (s *Service) DeleteGroup(ctx context.Context, tenantID, id string, m Meta) error {
	g, err := s.store.GetGroup(ctx, tenantID, id)
	if err != nil {
		return err
	}
	if err := s.store.DeleteGroup(ctx, tenantID, id); err != nil {
		return err
	}
	s.audit(ctx, tenantID, "group.deleted", m, id, map[string]string{"name": g.Name})
	return nil
}

// noteAdminGrant marks the event of a grant that includes one of roles, if any
// of them holds chabi:admin. The permission decides, not the role's name: any
// role can hold it.
func noteAdminGrant(md map[string]string, roles ...*domain.Role) {
	for _, r := range roles {
		noteAdminPermission(md, r.Permissions)
	}
}

// noteAdminPermission is noteAdminGrant for a list of permissions.
func noteAdminPermission(md map[string]string, permissions []string) {
	if slices.Contains(permissions, domain.PermissionAdmin) {
		md["grants_admin"] = "true"
	}
}

// AssignGroupRole gives every member of the group the role. What its audit
// event says is read before the write, so that a failed read refuses the grant
// instead of leaving it without its record.
func (s *Service) AssignGroupRole(ctx context.Context, tenantID, groupID, roleID string, m Meta) error {
	r, err := s.store.GetRole(ctx, tenantID, roleID)
	if err != nil {
		return err
	}
	_, members, err := s.store.ListGroupMembers(ctx, tenantID, groupID, store.Page{Limit: 1})
	if err != nil {
		return err
	}
	if err := s.store.AssignGroupRole(ctx, tenantID, groupID, roleID, s.now()); err != nil {
		return err
	}
	md := map[string]string{"role_id": roleID, "member_count": itoa(members)}
	noteAdminGrant(md, r)
	s.audit(ctx, tenantID, "group.role.assigned", m, groupID, md)
	return nil
}

func (s *Service) UnassignGroupRole(ctx context.Context, tenantID, groupID, roleID string, m Meta) error {
	if err := s.store.UnassignGroupRole(ctx, tenantID, groupID, roleID); err != nil {
		return err
	}
	s.audit(ctx, tenantID, "group.role.unassigned", m, groupID, map[string]string{"role_id": roleID})
	return nil
}

// AddGroupMember gives the user every role of the group. The roles are read
// before the write, as in AssignGroupRole.
func (s *Service) AddGroupMember(ctx context.Context, tenantID, groupID, userID string, m Meta) error {
	roles, err := s.store.ListGroupRoles(ctx, tenantID, groupID)
	if err != nil {
		return err
	}
	if err := s.store.AddGroupMember(ctx, tenantID, groupID, userID, s.now()); err != nil {
		return err
	}
	md := map[string]string{"user_id": userID}
	noteAdminGrant(md, roles...)
	s.audit(ctx, tenantID, "group.member.added", m, groupID, md)
	return nil
}

func (s *Service) RemoveGroupMember(ctx context.Context, tenantID, groupID, userID string, m Meta) error {
	if err := s.store.RemoveGroupMember(ctx, tenantID, groupID, userID); err != nil {
		return err
	}
	s.audit(ctx, tenantID, "group.member.removed", m, groupID, map[string]string{"user_id": userID})
	return nil
}

// ListGroupRoles returns the group's roles with their permissions, sorted by
// name.
func (s *Service) ListGroupRoles(ctx context.Context, tenantID, groupID string) ([]*domain.Role, error) {
	if _, err := s.store.GetGroup(ctx, tenantID, groupID); err != nil {
		return nil, err
	}
	return s.store.ListGroupRoles(ctx, tenantID, groupID)
}

// ListUserGroups returns the groups the user is in, sorted by name.
func (s *Service) ListUserGroups(ctx context.Context, tenantID, userID string) ([]*domain.Group, error) {
	if _, err := s.store.GetUser(ctx, tenantID, userID); err != nil {
		return nil, err
	}
	return s.store.ListUserGroups(ctx, tenantID, userID)
}
