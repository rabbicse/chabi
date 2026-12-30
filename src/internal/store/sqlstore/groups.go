package sqlstore

import (
	"cmp"
	"context"
	"database/sql"
	"slices"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
)

var _ store.Groups = (*Store)(nil)

const groupCols = "id, tenant_id, name, description, created_at, updated_at"

func scanGroup(r scanner) (*domain.Group, error) {
	var g domain.Group
	var c, u int64
	if err := r.Scan(&g.ID, &g.TenantID, &g.Name, &g.Description, &c, &u); err != nil {
		return nil, mapErr(err)
	}
	g.CreatedAt, g.UpdatedAt = fromMs(c), fromMs(u)
	return &g, nil
}

// byName orders by name and then ID, byte by byte. The unpaged lists are sorted
// here and not with ORDER BY, because collations differ between databases.
func byName(aName, aID, bName, bID string) int {
	return cmp.Or(cmp.Compare(aName, bName), cmp.Compare(aID, bID))
}

// queryAll reads every row of a query. The list is never nil. It closes the
// rows before it returns, so that the caller can use the connection again.
func queryAll[T any](ctx context.Context, s *Store, scan func(scanner) (T, error), query string, args ...any) ([]T, error) {
	rows, err := s.db.QueryContext(ctx, s.q(query), args...)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	out := []T{}
	for rows.Next() {
		v, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, mapErr(rows.Err())
}

// lockRow locks one row until the transaction ends, and returns
// domain.ErrNotFound if there is none. It writes a value back unchanged, as
// SQLite has no SELECT ... FOR UPDATE. It must be the first statement of its
// transaction: on MySQL a read before it would fix the snapshot that later
// reads see, and a count could then miss what the previous holder of the lock
// has written.
func (s *Store) lockRow(ctx context.Context, tx *sql.Tx, table, where string, args ...any) error {
	res, err := tx.ExecContext(ctx, s.q("UPDATE "+table+" SET updated_at = updated_at WHERE "+where), args...)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n == 0 {
		return domain.ErrNotFound
	}
	return err
}

func (s *Store) CreateGroup(ctx context.Context, g *domain.Group) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if err := s.lockRow(ctx, tx, "tenants", "id = ?", g.TenantID); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRowContext(ctx, s.q("SELECT COUNT(*) FROM user_groups WHERE tenant_id = ?"), g.TenantID).Scan(&n); err != nil {
			return err
		}
		if n >= domain.MaxGroupsPerTenant {
			return domain.ErrGroupLimitReached
		}
		_, err := tx.ExecContext(ctx, s.q("INSERT INTO user_groups ("+groupCols+") VALUES (?,?,?,?,?,?)"),
			g.ID, g.TenantID, g.Name, g.Description, ms(g.CreatedAt), ms(g.UpdatedAt))
		return err
	})
}

func (s *Store) GetGroup(ctx context.Context, tenantID, id string) (*domain.Group, error) {
	return scanGroup(s.db.QueryRowContext(ctx, s.q("SELECT "+groupCols+" FROM user_groups WHERE tenant_id = ? AND id = ?"), tenantID, id))
}

func (s *Store) ListGroups(ctx context.Context, tenantID string, p store.Page) ([]*domain.Group, int, error) {
	return list(ctx, s, groupCols, "user_groups", "tenant_id = ?", []any{tenantID}, p, scanGroup)
}

func (s *Store) UpdateGroup(ctx context.Context, g *domain.Group, expect time.Time) error {
	return s.execCAS(ctx, expect, "UPDATE user_groups SET name = ?, description = ?, updated_at = ? WHERE tenant_id = ? AND id = ?",
		[]any{g.Name, g.Description, ms(g.UpdatedAt), g.TenantID, g.ID}, "user_groups", "tenant_id = ? AND id = ?", g.TenantID, g.ID)
}

func (s *Store) DeleteGroup(ctx context.Context, tenantID, id string) error {
	// The foreign keys delete the assignments and memberships.
	return s.execOne(ctx, "DELETE FROM user_groups WHERE tenant_id = ? AND id = ?", tenantID, id)
}

// groupLink is a relation with a limit on how many others one owner has.
type groupLink struct {
	table                string
	ownerTable, ownerCol string
	otherTable, otherCol string
	limit                int
	full                 error
}

var (
	groupRoleLink = groupLink{"user_group_roles", "user_groups", "group_id", "roles", "role_id",
		domain.MaxRolesPerGroup, domain.ErrGroupRoleLimitReached}
	// The limit is on the groups of a user, so the user is the owner.
	groupMemberLink = groupLink{"user_group_members", "users", "user_id", "user_groups", "group_id",
		domain.MaxGroupsPerUser, domain.ErrUserGroupLimitReached}
)

// addLink links owner and other, which must both belong to the tenant. The
// lock on the owner makes the count and the insert one step for all callers.
func (s *Store) addLink(ctx context.Context, l groupLink, tenantID, ownerID, otherID string, at time.Time) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if err := s.lockRow(ctx, tx, l.ownerTable, "tenant_id = ? AND id = ?", tenantID, ownerID); err != nil {
			return err
		}
		var others, linked, n int
		if err := tx.QueryRowContext(ctx, s.q(`SELECT
			(SELECT COUNT(*) FROM `+l.otherTable+` WHERE tenant_id = ? AND id = ?),
			(SELECT COUNT(*) FROM `+l.table+` WHERE `+l.ownerCol+` = ? AND `+l.otherCol+` = ?),
			(SELECT COUNT(*) FROM `+l.table+` WHERE `+l.ownerCol+` = ?)`),
			tenantID, otherID, ownerID, otherID, ownerID).Scan(&others, &linked, &n); err != nil {
			return err
		}
		switch {
		case others == 0:
			return domain.ErrNotFound
		case linked > 0:
			return nil
		case n >= l.limit:
			return l.full
		}
		_, err := tx.ExecContext(ctx, s.q("INSERT INTO "+l.table+" ("+l.ownerCol+", "+l.otherCol+", created_at) VALUES (?, ?, ?)"),
			ownerID, otherID, ms(at))
		return err
	})
}

// groupInTenant is true if the group belongs to the tenant. It names the group
// by ID, so that a DELETE with it locks no other group on MySQL.
const groupInTenant = "EXISTS (SELECT 1 FROM user_groups WHERE id = ? AND tenant_id = ?)"

func (s *Store) AssignGroupRole(ctx context.Context, tenantID, groupID, roleID string, at time.Time) error {
	return s.addLink(ctx, groupRoleLink, tenantID, groupID, roleID, at)
}

func (s *Store) UnassignGroupRole(ctx context.Context, tenantID, groupID, roleID string) error {
	return s.execOne(ctx, "DELETE FROM user_group_roles WHERE group_id = ? AND role_id = ? AND "+groupInTenant,
		groupID, roleID, groupID, tenantID)
}

func (s *Store) ListGroupRoles(ctx context.Context, tenantID, groupID string) ([]*domain.Role, error) {
	roles, err := queryAll(ctx, s, scanRole, `SELECT r.id, r.tenant_id, r.name, r.description, r.created_at, r.updated_at
		FROM user_group_roles gr JOIN user_groups g ON g.id = gr.group_id JOIN roles r ON r.id = gr.role_id
		WHERE g.tenant_id = ? AND r.tenant_id = ? AND gr.group_id = ?`, tenantID, tenantID, groupID)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(roles, func(a, b *domain.Role) int { return byName(a.Name, a.ID, b.Name, b.ID) })
	return roles, s.loadPermissions(ctx, roles)
}

func (s *Store) AddGroupMember(ctx context.Context, tenantID, groupID, userID string, at time.Time) error {
	return s.addLink(ctx, groupMemberLink, tenantID, userID, groupID, at)
}

func (s *Store) RemoveGroupMember(ctx context.Context, tenantID, groupID, userID string) error {
	return s.execOne(ctx, "DELETE FROM user_group_members WHERE group_id = ? AND user_id = ? AND "+groupInTenant,
		groupID, userID, groupID, tenantID)
}

func (s *Store) ListGroupMembers(ctx context.Context, tenantID, groupID string, p store.Page) ([]*domain.User, int, error) {
	return list(ctx, s, userCols, "users", `tenant_id = ? AND id IN (SELECT m.user_id FROM user_group_members m
		JOIN user_groups g ON g.id = m.group_id WHERE g.tenant_id = ? AND m.group_id = ?)`,
		[]any{tenantID, tenantID, groupID}, p, scanUser)
}

func (s *Store) ListUserGroups(ctx context.Context, tenantID, userID string) ([]*domain.Group, error) {
	groups, err := queryAll(ctx, s, scanGroup, `SELECT g.id, g.tenant_id, g.name, g.description, g.created_at, g.updated_at
		FROM user_group_members m JOIN user_groups g ON g.id = m.group_id
		WHERE g.tenant_id = ? AND m.user_id = ?`, tenantID, userID)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(groups, func(a, b *domain.Group) int { return byName(a.Name, a.ID, b.Name, b.ID) })
	return groups, nil
}

// roleSource is one way in which a user has a role: through the group, or
// directly if the group's ID is "".
type roleSource struct {
	role  *domain.Role
	group domain.GroupRef
}

func scanRoleSource(r scanner) (roleSource, error) {
	x := roleSource{role: &domain.Role{Permissions: []string{}}}
	var c, u int64
	if err := r.Scan(&x.role.ID, &x.role.TenantID, &x.role.Name, &x.role.Description, &c, &u, &x.group.ID, &x.group.Name); err != nil {
		return x, mapErr(err)
	}
	x.role.CreatedAt, x.role.UpdatedAt = fromMs(c), fromMs(u)
	return x, nil
}

// ListEffectiveUserRoles is part of every sign-in, so it reads both kinds of
// role in one query, and their permissions in a second.
//
// The two are not one snapshot. A user who is taken out of a group in between,
// just before one of its roles gets a permission, can still be given that
// permission, and an access token keeps it until it expires. Every later call
// reads again.
func (s *Store) ListEffectiveUserRoles(ctx context.Context, tenantID, userID string) ([]*domain.EffectiveRole, error) {
	sources, err := queryAll(ctx, s, scanRoleSource, `SELECT r.id, r.tenant_id, r.name, r.description, r.created_at, r.updated_at,
			'' AS group_id, '' AS group_name
		FROM user_roles ur JOIN roles r ON r.id = ur.role_id
		WHERE r.tenant_id = ? AND ur.user_id = ?
		UNION ALL
		SELECT r.id, r.tenant_id, r.name, r.description, r.created_at, r.updated_at, g.id, g.name
		FROM user_group_members m JOIN user_groups g ON g.id = m.group_id
		JOIN user_group_roles gr ON gr.group_id = g.id JOIN roles r ON r.id = gr.role_id
		WHERE g.tenant_id = ? AND r.tenant_id = ? AND m.user_id = ?`, tenantID, userID, tenantID, tenantID, userID)
	if err != nil {
		return nil, err
	}
	// By role, and the sources of one role by group.
	slices.SortFunc(sources, func(a, b roleSource) int {
		return cmp.Or(byName(a.role.Name, a.role.ID, b.role.Name, b.role.ID),
			byName(a.group.Name, a.group.ID, b.group.Name, b.group.ID))
	})
	out := []*domain.EffectiveRole{}
	var roles []*domain.Role
	for _, x := range sources {
		if len(out) == 0 || out[len(out)-1].Role.ID != x.role.ID {
			out = append(out, &domain.EffectiveRole{Role: x.role, Groups: []domain.GroupRef{}})
			roles = append(roles, x.role)
		}
		e := out[len(out)-1]
		if x.group.ID == "" {
			e.Direct = true
		} else {
			e.Groups = append(e.Groups, x.group)
		}
	}
	return out, s.loadPermissions(ctx, roles)
}
