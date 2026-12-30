package mongostore

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store"
)

func addGroup(t *testing.T, st *Store, tenantID, name string) *domain.Group {
	t.Helper()
	g := &domain.Group{ID: security.NewID(), TenantID: tenantID, Name: name, CreatedAt: now, UpdatedAt: now}
	must(t, st.CreateGroup(t.Context(), g))
	return g
}

func addRole(t *testing.T, st *Store, tenantID, name string) *domain.Role {
	t.Helper()
	r := &domain.Role{ID: security.NewID(), TenantID: tenantID, Name: name, CreatedAt: now, UpdatedAt: now}
	must(t, st.CreateRole(t.Context(), r))
	return r
}

// pushRaw writes an entry into a list of one record, past all checks.
func pushRaw(t *testing.T, c *mongo.Collection, id, list, key, value string) {
	t.Helper()
	must(t, update(t.Context(), c, bson.D{eq("_id", id)}, bson.D{eq("$push", bson.D{
		eq(list, bson.D{eq(key, value), eq("created_at", now)})})}))
}

func wantNames(t *testing.T, what string, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("%s: got %q, want %q", what, got, want)
	}
}

func groupsOfUser(t *testing.T, st *Store, tenantID, userID string) (names []string) {
	t.Helper()
	groups, err := st.ListUserGroups(t.Context(), tenantID, userID)
	must(t, err)
	for _, g := range groups {
		names = append(names, g.Name)
	}
	return names
}

func rolesOfGroup(t *testing.T, st *Store, tenantID, groupID string) (names []string) {
	t.Helper()
	roles, err := st.ListGroupRoles(t.Context(), tenantID, groupID)
	must(t, err)
	for _, r := range roles {
		names = append(names, r.Name)
	}
	return names
}

// effectiveRoles lists a user's effective roles as "role from direct,group".
func effectiveRoles(t *testing.T, st *Store, tenantID, userID string) (out []string) {
	t.Helper()
	roles, err := st.ListEffectiveUserRoles(t.Context(), tenantID, userID)
	must(t, err)
	for _, r := range roles {
		var from []string
		if r.Direct {
			from = append(from, "direct")
		}
		for _, g := range r.Groups {
			from = append(from, g.Name)
		}
		out = append(out, r.Role.Name+" from "+strings.Join(from, ","))
	}
	return out
}

// atOnce calls fn n times at the same time.
func atOnce(n int, fn func(i int) error) []error {
	errs := make([]error, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs[i] = fn(i)
		}()
	}
	close(start)
	wg.Wait()
	return errs
}

// wantOutcomes checks that exactly ok of the errors are nil and that all others
// are other.
func wantOutcomes(t *testing.T, errs []error, ok int, other error) {
	t.Helper()
	n := 0
	for _, err := range errs {
		switch {
		case err == nil:
			n++
		case !errors.Is(err, other):
			t.Fatalf("got error %v, want nil or %v", err, other)
		}
	}
	if n != ok {
		t.Fatalf("%d of %d calls succeeded, want %d", n, len(errs), ok)
	}
}

// TestMongoOldUserHasNoGroups: users written before groups have no groups
// field. They are in none, have their direct roles only, and can join one. For
// a user in no group, the effective roles take no more reads than the direct
// ones, and otherwise one more.
func TestMongoOldUserHasNoGroups(t *testing.T) {
	var finds atomic.Int32
	st := newStore(t, func(command, _ string, _ bson.Raw) {
		if command == "find" {
			finds.Add(1)
		}
	})
	ctx := t.Context()
	tn := addPeople(t, st).tenant.ID
	_, err := st.users.InsertOne(ctx, bson.D{eq("_id", "u1"), eq("tenant_id", tn), eq("email", "old@example.com"),
		eq("name", "Old"), eq("password_hash", "h"), eq("status", "active"), eq("email_verified", true),
		eq("failed_logins", 0), eq("locked_until", nil), eq("last_login_at", nil),
		eq("created_at", now), eq("updated_at", now)})
	must(t, err)
	direct, shared := addRole(t, st, tn, "direct"), addRole(t, st, tn, "shared")
	must(t, st.CreatePermission(ctx, &domain.Permission{ID: security.NewID(), TenantID: tn, Name: "doc:read", CreatedAt: now}))
	must(t, st.SetRolePermissions(ctx, tn, direct.ID, []string{"doc:read"}, now, time.Time{}))
	must(t, st.AssignRole(ctx, tn, "u1", direct.ID, now))
	g := addGroup(t, st, tn, "staff")
	must(t, st.AssignGroupRole(ctx, tn, g.ID, shared.ID, now))

	effective := func(reads int32, want ...string) {
		t.Helper()
		finds.Store(0)
		wantNames(t, "effective roles", effectiveRoles(t, st, tn, "u1"), want...)
		if n := finds.Load(); n != reads {
			t.Fatalf("the effective roles took %d reads, want %d", n, reads)
		}
	}
	wantNames(t, "groups", groupsOfUser(t, st, tn, "u1"))
	effective(3, "direct from direct")
	must(t, st.AddGroupMember(ctx, tn, g.ID, "u1", now))
	wantNames(t, "groups", groupsOfUser(t, st, tn, "u1"), "staff")
	effective(4, "direct from direct", "shared from staff")
}

// TestMongoGroupLeftoversAreIgnored: MongoDB has no foreign keys, so documents
// can name groups and roles that are gone. Those give nothing, are in no list,
// and cannot be taken away as if they were there.
func TestMongoGroupLeftoversAreIgnored(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	p := addPeople(t, st)
	tn, u := p.tenant.ID, p.user.ID
	g, role := addGroup(t, st, tn, "staff"), addRole(t, st, tn, "reader")
	must(t, st.AssignGroupRole(ctx, tn, g.ID, role.ID, now))
	must(t, st.AddGroupMember(ctx, tn, g.ID, u, now))
	pushRaw(t, st.users, u, "groups", "group_id", "gone-group")
	pushRaw(t, st.users, u, "roles", "role_id", "gone-role")
	pushRaw(t, st.groups, g.ID, "roles", "role_id", "gone-role")

	wantNames(t, "groups", groupsOfUser(t, st, tn, u), "staff")
	wantNames(t, "roles of the group", rolesOfGroup(t, st, tn, g.ID), "reader")
	wantNames(t, "effective roles", effectiveRoles(t, st, tn, u), "reader from staff")
	members, total, err := st.ListGroupMembers(ctx, tn, "gone-group", store.Page{Limit: 10})
	must(t, err)
	if total != 0 || len(members) != 0 {
		t.Fatalf("a group that is gone has %d members", total)
	}
	if err := st.UnassignGroupRole(ctx, tn, g.ID, "gone-role"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("unassigning a role that is gone: %v, want ErrNotFound", err)
	}
	if err := st.RemoveGroupMember(ctx, tn, "gone-group", u); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("leaving a group that is gone: %v, want ErrNotFound", err)
	}

	// The deletes leave nothing behind when they are not interrupted.
	must(t, st.DeleteRole(ctx, tn, role.ID))
	must(t, st.DeleteGroup(ctx, tn, g.ID))
	if n := count(t, st.groups, bson.D{eq("roles.role_id", role.ID)}); n != 0 {
		t.Fatalf("%d groups still name the deleted role", n)
	}
	if n := count(t, st.users, bson.D{eq("groups.group_id", g.ID)}); n != 0 {
		t.Fatalf("%d users still name the deleted group", n)
	}
}

// TestMongoGroupLeftoversDoNotCountTowardLimits: an entry of a deleted group or
// role takes up a place in the document, but must not take one from the user or
// the group. Entries that are live are never removed to make room.
func TestMongoGroupLeftoversDoNotCountTowardLimits(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	p := addPeople(t, st)
	tn, u := p.tenant.ID, p.user.ID

	t.Run("groups per user", func(t *testing.T) {
		groups := make([]*domain.Group, domain.MaxGroupsPerUser+1)
		for i := range groups {
			groups[i] = addGroup(t, st, tn, fmt.Sprintf("g%02d", i))
		}
		pushRaw(t, st.users, u, "groups", "group_id", "gone")
		join := func(i int) error { return st.AddGroupMember(ctx, tn, groups[i].ID, u, now) }
		for i := range domain.MaxGroupsPerUser - 1 {
			must(t, join(i))
		}
		must(t, join(49)) // the document held 50 entries, one of them a leftover
		if err := join(50); !errors.Is(err, domain.ErrUserGroupLimitReached) {
			t.Fatalf("the 51st group: %v, want ErrUserGroupLimitReached", err)
		}
		if n := len(groupsOfUser(t, st, tn, u)); n != 50 {
			t.Fatalf("the user is in %d groups, want 50", n)
		}
	})

	t.Run("roles per group", func(t *testing.T) {
		g := addGroup(t, st, tn, "full")
		roles := make([]*domain.Role, domain.MaxRolesPerGroup+1)
		for i := range roles {
			roles[i] = addRole(t, st, tn, fmt.Sprintf("r%02d", i))
		}
		pushRaw(t, st.groups, g.ID, "roles", "role_id", "gone")
		assign := func(i int) error { return st.AssignGroupRole(ctx, tn, g.ID, roles[i].ID, now) }
		for i := range domain.MaxRolesPerGroup - 1 {
			must(t, assign(i))
		}
		must(t, assign(49))
		if err := assign(50); !errors.Is(err, domain.ErrGroupRoleLimitReached) {
			t.Fatalf("the 51st role: %v, want ErrGroupRoleLimitReached", err)
		}
		if n := len(rolesOfGroup(t, st, tn, g.ID)); n != 50 {
			t.Fatalf("the group has %d roles, want 50", n)
		}
	})
}

// TestMongoGroupsStayInTheirTenant: a group or role ID of another tenant that is
// in a document gives nothing, whichever way it got there.
func TestMongoGroupsStayInTheirTenant(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	p, other := addPeople(t, st), addPeople(t, st)
	tn, u := p.tenant.ID, p.user.ID
	own, theirs := addRole(t, st, tn, "ours"), addRole(t, st, other.tenant.ID, "theirs")
	g, foreign := addGroup(t, st, tn, "staff"), addGroup(t, st, other.tenant.ID, "foreign")
	must(t, st.AddGroupMember(ctx, tn, g.ID, u, now))

	// The user names a group of the other tenant. It has a role of the user's
	// own tenant, so that only the check of the group can stop it.
	pushRaw(t, st.users, u, "groups", "group_id", foreign.ID)
	pushRaw(t, st.groups, foreign.ID, "roles", "role_id", own.ID)
	wantNames(t, "groups", groupsOfUser(t, st, tn, u), "staff")
	wantNames(t, "effective roles with a foreign group", effectiveRoles(t, st, tn, u))
	if _, total, err := st.ListGroupMembers(ctx, other.tenant.ID, foreign.ID, store.Page{Limit: 10}); err != nil || total != 0 {
		t.Fatalf("the foreign group has %d members (%v), want none", total, err)
	}

	// The user's own group, and the user, name a role of the other tenant.
	pushRaw(t, st.groups, g.ID, "roles", "role_id", theirs.ID)
	wantNames(t, "roles of the group", rolesOfGroup(t, st, tn, g.ID))
	wantNames(t, "effective roles with a foreign role in a group", effectiveRoles(t, st, tn, u))
	pushRaw(t, st.users, u, "roles", "role_id", theirs.ID)
	wantNames(t, "effective roles with a foreign direct role", effectiveRoles(t, st, tn, u))
}

// TestMongoGroupSlots: the slots are what holds the limit of groups per tenant.
// A slot that is taken in the meantime is not an error while others are free,
// and is told apart from a name that is taken.
func TestMongoGroupSlots(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	tn := addPeople(t, st).tenant.ID
	slots := func(want int) {
		t.Helper()
		docs, err := findAll[struct {
			Slot *int `bson:"slot"`
		}](ctx, st.groups, bson.D{eq("tenant_id", tn)})
		must(t, err)
		seen := map[int]bool{}
		for _, d := range docs {
			if d.Slot == nil || *d.Slot < 0 || *d.Slot >= domain.MaxGroupsPerTenant || seen[*d.Slot] {
				t.Fatalf("a group has a slot that is missing, out of range or used twice: %v", d.Slot)
			}
			seen[*d.Slot] = true
		}
		if len(seen) != want {
			t.Fatalf("%d groups, want %d", len(seen), want)
		}
	}
	create := func(name string) error {
		return st.CreateGroup(ctx, &domain.Group{ID: security.NewID(), TenantID: tn, Name: name, CreatedAt: now, UpdatedAt: now})
	}

	// With room for all, all succeed, except those with the same name.
	wantOutcomes(t, atOnce(8, func(i int) error { return create(fmt.Sprintf("first-%d", i)) }), 8, nil)
	wantOutcomes(t, atOnce(8, func(int) error { return create("same") }), 1, domain.ErrConflict)
	slots(9)
	for i := 9; i < 496; i++ {
		must(t, create(fmt.Sprintf("g%d", i)))
	}
	// 8 callers and 4 free slots, so that some must meet on one.
	var last [8]string
	for i := range last {
		last[i] = fmt.Sprintf("last-%d", i)
	}
	for range 5 {
		wantOutcomes(t, atOnce(8, func(i int) error { return create(last[i]) }), 4, domain.ErrGroupLimitReached)
		slots(500)
		docs, err := findAll[groupDoc](ctx, st.groups, bson.D{eq("tenant_id", tn), eq("name", bson.D{eq("$in", last[:])})})
		must(t, err)
		for _, d := range docs {
			must(t, st.DeleteGroup(ctx, tn, d.ID))
		}
		slots(496)
	}
	for i := range 3 {
		must(t, create(fmt.Sprintf("more-%d", i)))
	}
	if err := create("same"); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("a taken name with one free slot: %v, want ErrConflict", err)
	}
	g := addGroup(t, st, tn, "500th")
	slots(500)
	if err := create("501st"); !errors.Is(err, domain.ErrGroupLimitReached) {
		t.Fatalf("the 501st group: %v, want ErrGroupLimitReached", err)
	}
	must(t, st.DeleteGroup(ctx, tn, g.ID))
	must(t, create("501st"))
	slots(500)
}

// TestMongoGroupSameAssignmentAtOnce: when nothing is added because another
// caller has just done it, the store must see that caller's write to know why.
// Only a linearizable read is sure to.
func TestMongoGroupSameAssignmentAtOnce(t *testing.T) {
	var armed atomic.Bool
	var weak, strong atomic.Int32
	st := newStore(t, func(command, collection string, full bson.Raw) {
		if !armed.Load() || command != "find" || collection != "users" {
			return
		}
		if linearizable(full) {
			strong.Add(1)
		} else {
			weak.Add(1)
		}
	})
	ctx := t.Context()
	p := addPeople(t, st)
	tn := p.tenant.ID
	for i := range domain.MaxGroupsPerUser - 1 {
		must(t, st.AddGroupMember(ctx, tn, addGroup(t, st, tn, fmt.Sprintf("g%d", i)).ID, p.user.ID, now))
	}
	last := addGroup(t, st, tn, "last")
	join := func(int) error { return st.AddGroupMember(ctx, tn, last.ID, p.user.ID, now) }
	for range 5 {
		wantOutcomes(t, atOnce(8, join), 8, nil)
		if n := len(groupsOfUser(t, st, tn, p.user.ID)); n != 50 {
			t.Fatalf("the user is in %d groups, want 50", n)
		}
		must(t, st.RemoveGroupMember(ctx, tn, last.ID, p.user.ID))
	}
	must(t, join(0))
	armed.Store(true)
	must(t, join(0))
	if weak.Load() != 0 || strong.Load() != 1 {
		t.Fatalf("a repeated join sent %d linearizable and %d other reads of the user, want 1 and 0", strong.Load(), weak.Load())
	}
}

// TestMongoUserUpdateKeepsGroups: updates write their own fields only.
func TestMongoUserUpdateKeepsGroups(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	p := addPeople(t, st)
	tn := p.tenant.ID
	g, role := addGroup(t, st, tn, "staff"), addRole(t, st, tn, "reader")
	must(t, st.AssignGroupRole(ctx, tn, g.ID, role.ID, now))
	must(t, st.AddGroupMember(ctx, tn, g.ID, p.user.ID, now))
	field := func(c *mongo.Collection, id, name string) string {
		t.Helper()
		raw, err := c.FindOne(ctx, bson.D{eq("_id", id)}).Raw()
		must(t, err)
		v, err := raw.LookupErr(name)
		if err != nil {
			t.Fatalf("%s has no %s: %v", c.Name(), name, err)
		}
		return v.String()
	}
	memberships, slot, roles := field(st.users, p.user.ID, "groups"), field(st.groups, g.ID, "slot"), field(st.groups, g.ID, "roles")

	u := *p.user
	u.Name, u.UpdatedAt = "Renamed", now.Add(time.Minute)
	must(t, st.UpdateUser(ctx, &u, now))
	renamed := *g
	renamed.Name, renamed.UpdatedAt = "people", now.Add(time.Minute)
	must(t, st.UpdateGroup(ctx, &renamed, now))

	if got := field(st.users, p.user.ID, "groups"); got != memberships {
		t.Fatalf("after UpdateUser groups = %s, want %s", got, memberships)
	}
	if got := field(st.groups, g.ID, "slot"); got != slot {
		t.Fatalf("after UpdateGroup slot = %s, want %s", got, slot)
	}
	if got := field(st.groups, g.ID, "roles"); got != roles {
		t.Fatalf("after UpdateGroup roles = %s, want %s", got, roles)
	}
	wantNames(t, "effective roles", effectiveRoles(t, st, tn, p.user.ID), "reader from people")
}

// TestMongoGroupMembersUseTheirIndex: the index has both the tenant and the
// group, in the order of the list, so a page reads neither the users outside
// the group nor all the members.
func TestMongoGroupMembersUseTheirIndex(t *testing.T) {
	st := newStore(t)
	p := addPeople(t, st)
	tn := p.tenant.ID
	g := addGroup(t, st, tn, "staff")
	must(t, st.AddGroupMember(t.Context(), tn, g.ID, p.user.ID, now))
	for range 30 {
		addUser(t, st, tn)
	}
	var got struct {
		Planner struct {
			Winning bson.Raw `bson:"winningPlan"`
		} `bson:"queryPlanner"`
	}
	must(t, st.users.Database().RunCommand(t.Context(), bson.D{
		eq("explain", bson.D{eq("find", "users"), eq("filter", membersOf(tn, g.ID)),
			eq("sort", bson.D{eq("created_at", -1), eq("_id", 1)}), eq("limit", 20)}),
		eq("verbosity", "queryPlanner"),
	}).Decode(&got))
	stages, used := planStages(got.Planner.Winning), planStrings(got.Planner.Winning, "indexName")
	if want := []string{"tenant_id_1_groups.group_id_1_created_at_-1__id_1"}; !slices.Equal(used, want) || slices.Contains(stages, "SORT") {
		t.Fatalf("indexes %v and stages %v, want index %v and no sort", used, stages, want)
	}
}

// TestMongoGroupReadsAskForNoMoreThanTheyNeed: a role that the user has several
// times is asked for once, and the list of a user's groups leaves out roles.
func TestMongoGroupReadsAskForNoMoreThanTheyNeed(t *testing.T) {
	var roleIDs, groupFinds, withoutRoles atomic.Int32
	st := newStore(t, func(command, collection string, full bson.Raw) {
		switch {
		case command == "find" && collection == "roles":
			if ids, ok := full.Lookup("filter", "_id", "$in").ArrayOK(); ok {
				values, _ := ids.Values()
				roleIDs.Store(int32(len(values)))
			}
		case command == "find" && collection == "user_groups":
			groupFinds.Add(1)
			if _, err := full.LookupErr("projection", "roles"); err == nil {
				withoutRoles.Add(1)
			}
		}
	})
	ctx := t.Context()
	p := addPeople(t, st)
	tn, u := p.tenant.ID, p.user.ID
	shared, other := addRole(t, st, tn, "shared"), addRole(t, st, tn, "other")
	must(t, st.AssignRole(ctx, tn, u, shared.ID, now))
	for _, name := range []string{"a", "b", "c"} {
		g := addGroup(t, st, tn, name)
		must(t, st.AssignGroupRole(ctx, tn, g.ID, shared.ID, now))
		must(t, st.AssignGroupRole(ctx, tn, g.ID, other.ID, now))
		must(t, st.AddGroupMember(ctx, tn, g.ID, u, now))
	}
	wantNames(t, "effective roles", effectiveRoles(t, st, tn, u), "other from a,b,c", "shared from direct,a,b,c")
	if n := roleIDs.Load(); n != 2 {
		t.Fatalf("the effective roles asked for %d role IDs, want 2", n)
	}
	groupFinds.Store(0)
	withoutRoles.Store(0)
	wantNames(t, "groups", groupsOfUser(t, st, tn, u), "a", "b", "c")
	if groupFinds.Load() != 1 || withoutRoles.Load() != 1 {
		t.Fatalf("the list of groups sent %d reads of groups, %d of them without the roles; want 1 and 1", groupFinds.Load(), withoutRoles.Load())
	}
}

// TestMongoGroupRoomIsUsed: after each removal of leftovers the store tries the
// write again, also when others fill the list in between, and it gives up after
// a fixed number of rounds.
func TestMongoGroupRoomIsUsed(t *testing.T) {
	var st *Store
	var p people
	var armed atomic.Bool
	var writes []string // in order: "push" or "pull"
	refills := 0        // how often a new leftover takes the room just made
	st = newStore(t, func(command, collection string, full bson.Raw) {
		if command != "update" || collection != "users" || !armed.CompareAndSwap(true, false) {
			return // not under test, or the refill below
		}
		defer armed.Store(true)
		if _, err := full.LookupErr("updates", "0", "u", "$pull"); err == nil {
			writes = append(writes, "pull")
			return
		}
		if len(writes) > 0 && refills > 0 {
			refills--
			pushRaw(t, st.users, p.user.ID, "groups", "group_id", security.NewID())
		}
		writes = append(writes, "push")
	})
	ctx := t.Context()
	p = addPeople(t, st)
	tn := p.tenant.ID
	for i := range domain.MaxGroupsPerUser - 1 {
		must(t, st.AddGroupMember(ctx, tn, addGroup(t, st, tn, fmt.Sprintf("g%d", i)).ID, p.user.ID, now))
	}
	last := addGroup(t, st, tn, "last")
	pushRaw(t, st.users, p.user.ID, "groups", "group_id", "gone")
	join := func(n int) error {
		refills, writes = n, nil
		armed.Store(true)
		defer armed.Store(false)
		return st.AddGroupMember(ctx, tn, last.ID, p.user.ID, now)
	}

	if err := join(3); !errors.Is(err, domain.ErrUserGroupLimitReached) {
		t.Fatalf("a list that is filled again each time: %v, want ErrUserGroupLimitReached", err)
	}
	wantNames(t, "writes", writes, "push", "pull", "push", "pull", "push", "pull", "push")
	must(t, join(2))
	wantNames(t, "writes", writes, "push", "pull", "push", "pull", "push", "pull", "push")
	if n := len(groupsOfUser(t, st, tn, p.user.ID)); n != 50 {
		t.Fatalf("the user is in %d groups, want 50", n)
	}
}

// TestMongoGroupDuplicateWithoutKeys: if the server does not say which index
// refused a new group, the store looks whether the name or the ID is taken.
func TestMongoGroupDuplicateWithoutKeys(t *testing.T) {
	st := newStore(t)
	tn, other := addPeople(t, st).tenant.ID, addPeople(t, st).tenant.ID
	g := addGroup(t, st, tn, "staff")
	for name, c := range map[string]struct {
		group domain.Group
		want  bool
	}{
		"name taken":                   {domain.Group{ID: "new", TenantID: tn, Name: "staff"}, false},
		"ID taken":                     {domain.Group{ID: g.ID, TenantID: other, Name: "new"}, false},
		"neither":                      {domain.Group{ID: "new", TenantID: tn, Name: "new"}, true},
		"name taken in another tenant": {domain.Group{ID: "new", TenantID: other, Name: "staff"}, true},
	} {
		got, err := st.slotTaken(t.Context(), &c.group, duplicateKeyError(t, 11000, nil))
		must(t, err)
		if got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

// duplicateKeyError is a write error as the server sends it, without keyPattern
// if keys is nil.
func duplicateKeyError(t *testing.T, code int, keys bson.D) error {
	t.Helper()
	reply := bson.D{eq("index", 0), eq("code", code)}
	if keys != nil {
		reply = append(reply, eq("keyPattern", keys))
	}
	raw, err := bson.Marshal(reply)
	must(t, err)
	return fmt.Errorf("insert: %w", mongo.WriteException{WriteErrors: mongo.WriteErrors{{Code: code, Raw: raw}}})
}

// TestGroupSlotTaken needs no database: the error says which index refused the
// write, or that it was something else, so nothing is read (st has no
// collections).
func TestGroupSlotTaken(t *testing.T) {
	st := &Store{}
	for name, c := range map[string]struct {
		err  error
		want bool
	}{
		"slot":        {duplicateKeyError(t, 11000, asc("tenant_id", "slot")), true},
		"name":        {duplicateKeyError(t, 11000, asc("tenant_id", "name")), false},
		"ID":          {duplicateKeyError(t, 11000, asc("_id")), false},
		"other error": {duplicateKeyError(t, 121, asc("tenant_id", "slot")), false},
		"not a write": {errors.New("x"), false},
	} {
		got, err := st.slotTaken(t.Context(), &domain.Group{}, c.err)
		must(t, err)
		if got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
	if keys := duplicateKeys(duplicateKeyError(t, 11000, nil)); keys != nil {
		t.Errorf("an error without keyPattern gave the keys %v", keys)
	}
}

// TestGroupDocs needs no database: a new group is one flat document without a
// list of roles ($push cannot add to null), and reads back with its roles.
func TestGroupDocs(t *testing.T) {
	g := domain.Group{ID: "g1", TenantID: "t1", Name: "staff", Description: "d", CreatedAt: now, UpdatedAt: now}
	raw, err := encode(newGroupDoc{Group: groupDoc(g), Slot: 7})
	must(t, err)
	var m bson.M
	must(t, bson.Unmarshal(raw, &m))
	if got, want := slices.Sorted(maps.Keys(m)), []string{"_id", "created_at", "description", "name", "slot", "tenant_id", "updated_at"}; !slices.Equal(got, want) {
		t.Fatalf("keys %v, want %v", got, want)
	}
	m["roles"] = bson.A{bson.D{eq("role_id", "r1"), eq("created_at", now)}}
	raw, err = bson.Marshal(m)
	must(t, err)
	var d groupWithRolesDoc
	must(t, bson.Unmarshal(raw, &d))
	if d.Group.ID != "g1" || d.Group.Name != "staff" || len(d.Roles) != 1 || d.Roles[0].RoleID != "r1" {
		t.Fatalf("read back as %+v", d)
	}
	var n namesDoc
	must(t, bson.Unmarshal(raw, &n))
	if !slices.Equal(n.roleIDs(), []string{"r1"}) || n.groupIDs() != nil {
		t.Fatalf("names %v and %v, want [r1] and none", n.roleIDs(), n.groupIDs())
	}
}
