package memory

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
)

var _ store.Groups = (*Store)(nil)

func (s *Store) groupLocked(tenantID, id string) (*domain.Group, error) {
	g, ok := s.groups[id]
	if !ok || g.TenantID != tenantID {
		return nil, domain.ErrNotFound
	}
	return g, nil
}

func cloneGroup(g *domain.Group) *domain.Group {
	c := *g
	return &c
}

func (s *Store) CreateGroup(_ context.Context, g *domain.Group) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.tenants[g.TenantID]; !ok {
		return domain.ErrNotFound
	}
	n, taken := 0, false
	for _, x := range s.groups {
		if x.TenantID == g.TenantID {
			n++
			taken = taken || x.Name == g.Name
		}
	}
	if n >= domain.MaxGroupsPerTenant {
		return domain.ErrGroupLimitReached
	}
	// A group ID is unique across tenants, as a primary key is.
	if _, ok := s.groups[g.ID]; ok || taken {
		return domain.ErrConflict
	}
	s.groups[g.ID] = cloneGroup(g)
	return nil
}

func (s *Store) GetGroup(_ context.Context, tenantID, id string) (*domain.Group, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.groupLocked(tenantID, id)
	if err != nil {
		return nil, err
	}
	return cloneGroup(g), nil
}

func (s *Store) ListGroups(_ context.Context, tenantID string, p store.Page) ([]*domain.Group, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var all []*domain.Group
	for _, g := range s.groups {
		if g.TenantID == tenantID {
			all = append(all, cloneGroup(g))
		}
	}
	out, total := page(all, p, func(g *domain.Group) time.Time { return g.CreatedAt }, func(g *domain.Group) string { return g.ID })
	return out, total, nil
}

func (s *Store) UpdateGroup(_ context.Context, g *domain.Group, expect time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, err := s.groupLocked(g.TenantID, g.ID)
	if err != nil {
		return err
	}
	if stale(cur.UpdatedAt, expect) {
		return store.ErrStale
	}
	for _, x := range s.groups {
		if x.ID != g.ID && x.TenantID == g.TenantID && x.Name == g.Name {
			return domain.ErrConflict
		}
	}
	cur.Name, cur.Description, cur.UpdatedAt = g.Name, g.Description, g.UpdatedAt
	return nil
}

func (s *Store) DeleteGroup(_ context.Context, tenantID, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.groupLocked(tenantID, id); err != nil {
		return err
	}
	delete(s.groups, id)
	delete(s.groupRoles, id)
	for _, set := range s.userGroups {
		delete(set, id)
	}
	return nil
}

func (s *Store) AssignGroupRole(_ context.Context, tenantID, groupID, roleID string, _ time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.groupLocked(tenantID, groupID); err != nil {
		return err
	}
	if _, err := s.roleLocked(tenantID, roleID); err != nil {
		return err
	}
	return addLimited(s.groupRoles, groupID, roleID, domain.MaxRolesPerGroup, domain.ErrGroupRoleLimitReached)
}

// addLimited adds value to the set of key. It returns full if the set has
// limit values already and value is not one of them.
func addLimited(sets map[string]map[string]bool, key, value string, limit int, full error) error {
	set := sets[key]
	if set[value] {
		return nil
	}
	if len(set) >= limit {
		return full
	}
	if set == nil {
		set = map[string]bool{}
		sets[key] = set
	}
	set[value] = true
	return nil
}

func (s *Store) UnassignGroupRole(_ context.Context, tenantID, groupID, roleID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.groupLocked(tenantID, groupID); err != nil {
		return err
	}
	if !s.groupRoles[groupID][roleID] {
		return domain.ErrNotFound
	}
	delete(s.groupRoles[groupID], roleID)
	return nil
}

func (s *Store) ListGroupRoles(_ context.Context, tenantID, groupID string) ([]*domain.Role, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []*domain.Role{}
	if _, err := s.groupLocked(tenantID, groupID); err != nil {
		return out, nil
	}
	for id := range s.groupRoles[groupID] {
		if r, err := s.roleLocked(tenantID, id); err == nil {
			out = append(out, cloneRole(r))
		}
	}
	slices.SortFunc(out, func(a, b *domain.Role) int { return cmp.Compare(a.Name, b.Name) })
	return out, nil
}

func (s *Store) AddGroupMember(_ context.Context, tenantID, groupID, userID string, _ time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.groupLocked(tenantID, groupID); err != nil {
		return err
	}
	if _, err := s.userLocked(tenantID, userID); err != nil {
		return err
	}
	return addLimited(s.userGroups, userID, groupID, domain.MaxGroupsPerUser, domain.ErrUserGroupLimitReached)
}

func (s *Store) RemoveGroupMember(_ context.Context, tenantID, groupID, userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.groupLocked(tenantID, groupID); err != nil {
		return err
	}
	if !s.userGroups[userID][groupID] {
		return domain.ErrNotFound
	}
	delete(s.userGroups[userID], groupID)
	return nil
}

func (s *Store) ListGroupMembers(_ context.Context, tenantID, groupID string, p store.Page) ([]*domain.User, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var all []*domain.User
	if _, err := s.groupLocked(tenantID, groupID); err == nil {
		for userID, set := range s.userGroups {
			if u, err := s.userLocked(tenantID, userID); err == nil && set[groupID] {
				all = append(all, cloneUser(u))
			}
		}
	}
	out, total := page(all, p, func(u *domain.User) time.Time { return u.CreatedAt }, func(u *domain.User) string { return u.ID })
	return out, total, nil
}

func (s *Store) ListUserGroups(_ context.Context, tenantID, userID string) ([]*domain.Group, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.userGroupsLocked(tenantID, userID), nil
}

// userGroupsLocked returns copies of the user's groups, sorted by name.
func (s *Store) userGroupsLocked(tenantID, userID string) []*domain.Group {
	out := []*domain.Group{}
	for id := range s.userGroups[userID] {
		if g, err := s.groupLocked(tenantID, id); err == nil {
			out = append(out, cloneGroup(g))
		}
	}
	slices.SortFunc(out, func(a, b *domain.Group) int { return cmp.Compare(a.Name, b.Name) })
	return out
}

func (s *Store) ListEffectiveUserRoles(_ context.Context, tenantID, userID string) ([]*domain.EffectiveRole, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	byID := map[string]*domain.EffectiveRole{}
	out := []*domain.EffectiveRole{}
	// entry returns the one entry of a role, or nil if the tenant has no
	// such role.
	entry := func(roleID string) *domain.EffectiveRole {
		if e := byID[roleID]; e != nil {
			return e
		}
		r, err := s.roleLocked(tenantID, roleID)
		if err != nil {
			return nil
		}
		e := &domain.EffectiveRole{Role: cloneRole(r), Groups: []domain.GroupRef{}}
		byID[roleID] = e
		out = append(out, e)
		return e
	}
	for id := range s.userRoles[userID] {
		if e := entry(id); e != nil {
			e.Direct = true
		}
	}
	// The groups come sorted, so each role's list of them is too.
	for _, g := range s.userGroupsLocked(tenantID, userID) {
		for id := range s.groupRoles[g.ID] {
			if e := entry(id); e != nil {
				e.Groups = append(e.Groups, domain.GroupRef{ID: g.ID, Name: g.Name})
			}
		}
	}
	slices.SortFunc(out, func(a, b *domain.EffectiveRole) int {
		return cmp.Or(cmp.Compare(a.Role.Name, b.Role.Name), cmp.Compare(a.Role.ID, b.Role.ID))
	})
	return out, nil
}
