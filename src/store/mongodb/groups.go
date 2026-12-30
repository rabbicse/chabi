package mongostore

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/mongo/readconcern"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
)

var _ store.Groups = (*Store)(nil)

// ---- groups ----

func toGroup(d *groupDoc) *domain.Group { return (*domain.Group)(d) }

// CreateGroup holds the limit of groups per tenant with slots: each group has a
// number below the limit that no other group of the tenant has, which a unique
// index guarantees. Groups created at the same moment may pick the same slot;
// all but one of them then try another. A slot found taken is not tried again,
// so this ends.
func (s *Store) CreateGroup(ctx context.Context, g *domain.Group) error {
	if err := exists(ctx, s.tenants, bson.D{eq("_id", g.TenantID)}); err != nil {
		return err
	}
	type onlySlot struct {
		Slot int `bson:"slot"`
	}
	docs, err := findAll[onlySlot](ctx, s.groups, bson.D{eq("tenant_id", g.TenantID)},
		options.Find().SetProjection(bson.D{eq("_id", 0), eq("slot", 1)}))
	if err != nil {
		return err
	}
	used := map[int]bool{}
	for _, d := range docs {
		used[d.Slot] = true
	}
	for _, slot := range rand.Perm(domain.MaxGroupsPerTenant) {
		if used[slot] {
			continue
		}
		raw, err := encode(newGroupDoc{Group: groupDoc(*g), Slot: slot})
		if err != nil {
			return err
		}
		_, err = s.groups.InsertOne(ctx, raw)
		if err == nil {
			return nil
		}
		taken, readErr := s.slotTaken(ctx, g, err)
		if readErr != nil {
			return readErr
		}
		if !taken {
			return mapErr(err)
		}
	}
	return domain.ErrGroupLimitReached
}

// slotTaken reports whether an insert of g failed because another group has the
// slot, and not because of its name or ID. It relies on keyPattern in the
// server's write error, which names the index that refused the insert. MongoDB
// 8.0, which Chabi is tested with, sends it.
//
// If a server leaves it out, slotTaken looks for a group with the name or the
// ID, and takes the failure for a slot collision if there is none. That read may
// lag and miss a group that is being created. CreateGroup then only tries
// another slot, and looks again if that fails too.
func (s *Store) slotTaken(ctx context.Context, g *domain.Group, err error) (bool, error) {
	if !mongo.IsDuplicateKeyError(err) {
		return false, nil
	}
	if keys := duplicateKeys(err); keys != nil {
		_, missing := keys.LookupErr("slot")
		return missing == nil, nil
	}
	err = exists(ctx, s.groups, bson.D{eq("$or", bson.A{
		bson.D{eq("_id", g.ID)}, bson.D{eq("tenant_id", g.TenantID), eq("name", g.Name)}})})
	if errors.Is(err, domain.ErrNotFound) {
		return true, nil
	}
	return false, err
}

// duplicateKeys returns the keys of the unique index that refused a write, or
// nil if the error does not say.
func duplicateKeys(err error) bson.Raw {
	var failed mongo.WriteException
	if !errors.As(err, &failed) {
		return nil
	}
	for _, e := range failed.WriteErrors {
		if keys, ok := e.Raw.Lookup("keyPattern").DocumentOK(); ok && mongo.IsDuplicateKeyError(e) {
			return keys
		}
	}
	return nil
}

func (s *Store) GetGroup(ctx context.Context, tenantID, id string) (*domain.Group, error) {
	d, err := findOne[groupDoc](ctx, s.groups, owned(tenantID, id))
	return toGroup(d), err
}

func (s *Store) ListGroups(ctx context.Context, tenantID string, p store.Page) ([]*domain.Group, int, error) {
	return list(ctx, s.groups, bson.D{eq("tenant_id", tenantID)}, p, toGroup)
}

func (s *Store) UpdateGroup(ctx context.Context, g *domain.Group, expect time.Time) error {
	return updateCAS(ctx, s.groups, owned(g.TenantID, g.ID), set(
		eq("name", g.Name), eq("description", g.Description), eq("updated_at", g.UpdatedAt)), expect)
}

func (s *Store) DeleteGroup(ctx context.Context, tenantID, id string) error {
	if err := remove(ctx, s.groups, owned(tenantID, id)); err != nil {
		return err
	}
	// Its roles went with it. As in DeletePermission, the rest only tidies up:
	// memberships of a group that is gone are ignored.
	_, _ = s.users.UpdateMany(ctx, membersOf(tenantID, id),
		bson.D{eq("$pull", bson.D{eq("groups", bson.D{eq("group_id", id)})})})
	return nil
}

// membersOf matches the users of the tenant who name the group.
func membersOf(tenantID, groupID string) bson.D {
	return bson.D{eq("tenant_id", tenantID), eq("groups.group_id", groupID)}
}

// ---- roles and members of groups ----

// limitedList is a list inside a record, its holder, that names records of
// another collection and has a limit: the roles of a group, or the groups of a
// user. An entry whose record is gone, or is in another tenant, is a leftover.
// Reads ignore leftovers, and they do not count toward the limit.
type limitedList struct {
	holders    *mongo.Collection
	field, key string // the list, and the ID in each entry
	ids        func(*namesDoc) []string
	named      *mongo.Collection // the records that the IDs name
	limit      int
	full       error
}

func (s *Store) rolesOfGroups() limitedList {
	return limitedList{s.groups, "roles", "role_id", (*namesDoc).roleIDs, s.roles,
		domain.MaxRolesPerGroup, domain.ErrGroupRoleLimitReached}
}

func (s *Store) groupsOfUsers() limitedList {
	return limitedList{s.users, "groups", "group_id", (*namesDoc).groupIDs, s.groups,
		domain.MaxGroupsPerUser, domain.ErrUserGroupLimitReached}
}

// addRetries is how often add tries the write again.
const addRetries = 3

// add adds id to the list of one holder. The write itself checks that the list
// has room and does not have id yet, so callers at the same time cannot pass
// the limit together or add id twice.
//
// If the write matches nothing, add finds out why. That takes a linearizable
// read: a majority read may not show yet what another caller has just added,
// which is what stopped the write.
//
// Every removal of leftovers is followed by another write, so the last round
// removes none.
func (l limitedList) add(ctx context.Context, tenantID, holderID, id string, at time.Time) error {
	// As in AssignRole: if the record is deleted at the same moment, a leftover
	// stays behind.
	if err := exists(ctx, l.named, owned(tenantID, id)); err != nil {
		return err
	}
	holder := owned(tenantID, holderID)
	hasRoom := append(slices.Clip(holder), eq(l.field+"."+l.key, bson.D{eq("$ne", id)}),
		eq(fmt.Sprintf("%s.%d", l.field, l.limit-1), bson.D{eq("$exists", false)})) // the last place, counted from 0
	push := bson.D{eq("$push", bson.D{eq(l.field, bson.D{eq(l.key, id), eq("created_at", at)})})}
	linearizable := options.Collection().SetReadConcern(readconcern.Linearizable())
	for try := 0; ; try++ {
		err := update(ctx, l.holders, hasRoom, push)
		if !errors.Is(err, domain.ErrNotFound) {
			return err
		}
		d, err := findOne[namesDoc](ctx, l.holders.Clone(linearizable), holder, onlyNames())
		if err != nil {
			return err // domain.ErrNotFound if the holder is gone
		}
		ids := l.ids(d)
		if slices.Contains(ids, id) {
			return nil
		}
		if try == addRetries {
			return l.full
		}
		if len(ids) < l.limit {
			continue // it changed since the write
		}
		leftovers, err := l.leftovers(ctx, l.named.Clone(linearizable), tenantID, ids)
		if err != nil {
			return err
		}
		if len(leftovers) == 0 {
			return l.full
		}
		if err := update(ctx, l.holders, holder, bson.D{eq("$pull", bson.D{
			eq(l.field, bson.D{eq(l.key, bson.D{eq("$in", leftovers)})})})}); err != nil {
			return err
		}
	}
}

// leftovers returns those of the IDs that name no record of the tenant.
func (l limitedList) leftovers(ctx context.Context, named *mongo.Collection, tenantID string, ids []string) ([]string, error) {
	type onlyID struct {
		ID string `bson:"_id"`
	}
	docs, err := findAll[onlyID](ctx, named, bson.D{eq("tenant_id", tenantID), eq("_id", bson.D{eq("$in", ids)})},
		options.Find().SetProjection(bson.D{eq("_id", 1)}))
	if err != nil {
		return nil, err
	}
	live := map[string]bool{}
	for _, d := range docs {
		live[d.ID] = true
	}
	return slices.DeleteFunc(slices.Clone(ids), func(id string) bool { return live[id] }), nil
}

// remove takes id off the list of one holder. A leftover is not there to take.
func (l limitedList) remove(ctx context.Context, tenantID, holderID, id string) error {
	if err := exists(ctx, l.named, owned(tenantID, id)); err != nil {
		return err
	}
	return update(ctx, l.holders, append(owned(tenantID, holderID), eq(l.field+"."+l.key, id)),
		bson.D{eq("$pull", bson.D{eq(l.field, bson.D{eq(l.key, id)})})})
}

func (s *Store) AssignGroupRole(ctx context.Context, tenantID, groupID, roleID string, at time.Time) error {
	return s.rolesOfGroups().add(ctx, tenantID, groupID, roleID, at)
}

func (s *Store) UnassignGroupRole(ctx context.Context, tenantID, groupID, roleID string) error {
	return s.rolesOfGroups().remove(ctx, tenantID, groupID, roleID)
}

func (s *Store) AddGroupMember(ctx context.Context, tenantID, groupID, userID string, at time.Time) error {
	return s.groupsOfUsers().add(ctx, tenantID, userID, groupID, at)
}

func (s *Store) RemoveGroupMember(ctx context.Context, tenantID, groupID, userID string) error {
	return s.groupsOfUsers().remove(ctx, tenantID, userID, groupID)
}

// onlyNames reads no more than a namesDoc holds.
func onlyNames() options.Lister[options.FindOneOptions] {
	return options.FindOne().SetProjection(bson.D{eq("roles.role_id", 1), eq("groups.group_id", 1)})
}

// names reads the lists of one user or group. They are empty if there is no
// such record.
func names(ctx context.Context, c *mongo.Collection, tenantID, id string) (*namesDoc, error) {
	d, err := findOne[namesDoc](ctx, c, owned(tenantID, id), onlyNames())
	if errors.Is(err, domain.ErrNotFound) {
		return &namesDoc{}, nil
	}
	return d, err
}

// byName orders by name and then ID, both byte by byte.
func byName(aName, aID, bName, bID string) int {
	return cmp.Or(cmp.Compare(aName, bName), cmp.Compare(aID, bID))
}

// rolesNamed returns the roles of the tenant with these IDs, sorted by name. An
// ID may be given more than once.
func (s *Store) rolesNamed(ctx context.Context, tenantID string, ids []string) ([]*domain.Role, error) {
	if len(ids) == 0 {
		return []*domain.Role{}, nil
	}
	ids = slices.Compact(slices.Sorted(slices.Values(ids))) // several groups can have the same role
	docs, err := findAll[roleDoc](ctx, s.roles, bson.D{eq("tenant_id", tenantID), eq("_id", bson.D{eq("$in", ids)})})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(docs, func(a, b roleDoc) int { return byName(a.Name, a.ID, b.Name, b.ID) })
	return s.withPermissions(ctx, tenantID, docs)
}

// groupsNamed returns the groups of the tenant with these IDs, sorted by name.
func (s *Store) groupsNamed(ctx context.Context, tenantID string, ids []string, opts ...options.Lister[options.FindOptions]) ([]groupWithRolesDoc, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	docs, err := findAll[groupWithRolesDoc](ctx, s.groups, bson.D{eq("tenant_id", tenantID), eq("_id", bson.D{eq("$in", ids)})}, opts...)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(docs, func(a, b groupWithRolesDoc) int {
		return byName(a.Group.Name, a.Group.ID, b.Group.Name, b.Group.ID)
	})
	return docs, nil
}

func (s *Store) ListGroupRoles(ctx context.Context, tenantID, groupID string) ([]*domain.Role, error) {
	group, err := names(ctx, s.groups, tenantID, groupID)
	if err != nil {
		return nil, err
	}
	return s.rolesNamed(ctx, tenantID, group.roleIDs())
}

func (s *Store) ListGroupMembers(ctx context.Context, tenantID, groupID string, p store.Page) ([]*domain.User, int, error) {
	err := exists(ctx, s.groups, owned(tenantID, groupID))
	if errors.Is(err, domain.ErrNotFound) {
		return []*domain.User{}, 0, nil // users may still name a group that is gone
	}
	if err != nil {
		return nil, 0, err
	}
	return list(ctx, s.users, membersOf(tenantID, groupID), p, toUser)
}

func (s *Store) ListUserGroups(ctx context.Context, tenantID, userID string) ([]*domain.Group, error) {
	user, err := names(ctx, s.users, tenantID, userID)
	if err != nil {
		return nil, err
	}
	docs, err := s.groupsNamed(ctx, tenantID, user.groupIDs(), options.Find().SetProjection(bson.D{eq("roles", 0)}))
	if err != nil {
		return nil, err
	}
	out := make([]*domain.Group, len(docs))
	for i := range docs {
		out[i] = toGroup(&docs[i].Group)
	}
	return out, nil
}

// ListEffectiveUserRoles runs at every sign-in. It reads the user, their groups
// if they are in any, all the roles at once, and the permissions of those.
//
// These are up to four separate reads, not one snapshot (the SQL stores make
// two). If an administrator changes something in between, the answer can mix
// the state before and after: a user who is taken out of a group just before
// the group gets another role can still be given that role, although they never
// had it. An access token made from such an answer keeps it until it expires.
// Every later call reads again, so the next refresh, introspection or call to
// Chabi's API is right. A record deleted in between is left out.
func (s *Store) ListEffectiveUserRoles(ctx context.Context, tenantID, userID string) ([]*domain.EffectiveRole, error) {
	user, err := names(ctx, s.users, tenantID, userID)
	if err != nil {
		return nil, err
	}
	groups, err := s.groupsNamed(ctx, tenantID, user.groupIDs())
	if err != nil {
		return nil, err
	}
	direct := user.roleIDs()
	ids := slices.Clone(direct)
	from := map[string][]domain.GroupRef{} // by role; sorted, as the groups are
	for _, g := range groups {
		for _, r := range g.Roles {
			ids = append(ids, r.RoleID)
			from[r.RoleID] = append(from[r.RoleID], domain.GroupRef{ID: g.Group.ID, Name: g.Group.Name})
		}
	}
	roles, err := s.rolesNamed(ctx, tenantID, ids)
	if err != nil {
		return nil, err
	}
	out := make([]*domain.EffectiveRole, len(roles))
	for i, r := range roles {
		out[i] = &domain.EffectiveRole{Role: r, Direct: slices.Contains(direct, r.ID), Groups: from[r.ID]}
		if out[i].Groups == nil {
			out[i].Groups = []domain.GroupRef{}
		}
	}
	return out, nil
}
