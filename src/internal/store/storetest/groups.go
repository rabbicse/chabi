package storetest

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store"
)

// groupsOf returns the group part of the store under test. store.Groups is
// not part of store.Store until the service uses it, so a backend that does
// not have it yet skips the test, by name.
func groupsOf(t *testing.T, st store.Store) store.Groups {
	t.Helper()
	g, ok := st.(store.Groups)
	if !ok {
		t.Skipf("%T does not implement store.Groups yet: SQL gets it in Task 2, MongoDB in Task 3 and the cache wrapper in Task 4 of the groups plan", st)
	}
	return g
}

func (f fixture) groups() store.Groups { f.t.Helper(); return groupsOf(f.t, f.st) }

func newGroup(tenantID, name string, at time.Time) *domain.Group {
	return &domain.Group{ID: security.NewID(), TenantID: tenantID, Name: name, Description: "about " + name, CreatedAt: at, UpdatedAt: at}
}

func (f fixture) group(tenantID, name string) *domain.Group {
	f.t.Helper()
	g := newGroup(tenantID, name, ts(0))
	must(f.t, f.groups().CreateGroup(ctx, g))
	return g
}

// role creates a role with the permissions, and those that do not exist yet.
func (f fixture) role(tenantID, name string, permissions ...string) *domain.Role {
	f.t.Helper()
	r := &domain.Role{ID: security.NewID(), TenantID: tenantID, Name: name, CreatedAt: ts(0), UpdatedAt: ts(0)}
	must(f.t, f.st.CreateRole(ctx, r))
	for _, p := range permissions {
		err := f.st.CreatePermission(ctx, &domain.Permission{ID: security.NewID(), TenantID: tenantID, Name: p, CreatedAt: ts(0)})
		if !errors.Is(err, domain.ErrConflict) {
			must(f.t, err)
		}
	}
	must(f.t, f.st.SetRolePermissions(ctx, tenantID, r.ID, permissions, ts(0), time.Time{}))
	return r
}

func sameGroup(t *testing.T, got, want *domain.Group) {
	t.Helper()
	if got.ID != want.ID || got.TenantID != want.TenantID || got.Name != want.Name || got.Description != want.Description ||
		!got.CreatedAt.Equal(want.CreatedAt) || !got.UpdatedAt.Equal(want.UpdatedAt) {
		t.Fatalf("got group %+v, want %+v", got, want)
	}
}

func wantText(t *testing.T, what string, got []string, want ...string) {
	t.Helper()
	if fmt.Sprintf("%q", got) != fmt.Sprintf("%q", want) {
		t.Fatalf("%s = %q, want %q", what, got, want)
	}
}

// groupRoles lists a group's roles as "name[permissions]".
func (f fixture) groupRoles(tenantID, groupID string) []string {
	f.t.Helper()
	roles, err := f.groups().ListGroupRoles(ctx, tenantID, groupID)
	must(f.t, err)
	if roles == nil {
		f.t.Fatal("the list of a group's roles is nil, want an empty slice")
	}
	var out []string
	for _, r := range roles {
		out = append(out, r.Name+fmt.Sprint(r.Permissions))
	}
	return out
}

// members lists the emails of a group's members and checks the total.
func (f fixture) members(tenantID, groupID string) []string {
	f.t.Helper()
	users, total, err := f.groups().ListGroupMembers(ctx, tenantID, groupID, store.Page{Limit: 100})
	must(f.t, err)
	if total != len(users) {
		f.t.Fatalf("total of members = %d, but %d are listed", total, len(users))
	}
	var out []string
	for _, u := range users {
		out = append(out, u.Email)
	}
	return out
}

func (f fixture) userGroups(tenantID, userID string) []string {
	f.t.Helper()
	groups, err := f.groups().ListUserGroups(ctx, tenantID, userID)
	must(f.t, err)
	if groups == nil {
		f.t.Fatal("the list of a user's groups is nil, want an empty slice")
	}
	var out []string
	for _, g := range groups {
		out = append(out, g.Name)
	}
	return out
}

// effective lists a user's effective roles as "name[permissions] from ...",
// where the sources are "direct" and the names of groups.
func (f fixture) effective(tenantID, userID string) []string {
	f.t.Helper()
	roles, err := f.groups().ListEffectiveUserRoles(ctx, tenantID, userID)
	must(f.t, err)
	var out []string
	for _, r := range roles {
		if r.Groups == nil {
			f.t.Fatalf("the groups of the effective role %s are nil, want an empty slice", r.Role.Name)
		}
		var from []string
		if r.Direct {
			from = append(from, "direct")
		}
		for _, g := range r.Groups {
			if g.ID == "" {
				f.t.Fatalf("the effective role %s names the group %q without its ID", r.Role.Name, g.Name)
			}
			from = append(from, g.Name)
		}
		out = append(out, r.Role.Name+fmt.Sprint(r.Role.Permissions)+" from "+strings.Join(from, ","))
	}
	return out
}

func testGroups(t *testing.T, f fixture) {
	gs := f.groups()
	tn, other := f.tenant("acme"), f.tenant("beta")
	a := newGroup(tn.ID, "a-team", ts(0))
	must(t, gs.CreateGroup(ctx, a))
	got, err := gs.GetGroup(ctx, tn.ID, a.ID)
	must(t, err)
	sameGroup(t, got, a)
	// What a read returns is a copy.
	got.Name = "changed"
	got, err = gs.GetGroup(ctx, tn.ID, a.ID)
	must(t, err)
	sameGroup(t, got, a)

	// A name is taken in its tenant only; an ID in all of them.
	wantErr(t, gs.CreateGroup(ctx, newGroup(tn.ID, "a-team", ts(0))), domain.ErrConflict)
	foreign := newGroup(other.ID, "a-team", ts(0))
	must(t, gs.CreateGroup(ctx, foreign))
	for _, tenantID := range []string{tn.ID, other.ID} {
		dup := newGroup(tenantID, "unused", ts(0))
		dup.ID = a.ID
		wantErr(t, gs.CreateGroup(ctx, dup), domain.ErrConflict)
	}
	wantErr(t, gs.CreateGroup(ctx, newGroup("no-such-tenant", "x", ts(0))), domain.ErrNotFound)

	b := newGroup(tn.ID, "b-team", ts(time.Minute))
	must(t, gs.CreateGroup(ctx, b))
	list, total, err := gs.ListGroups(ctx, tn.ID, store.Page{Limit: 10})
	must(t, err)
	if total != 2 || len(list) != 2 {
		t.Fatalf("ListGroups: total=%d len=%d, want 2", total, len(list))
	}
	sameGroup(t, list[0], b) // newest first
	sameGroup(t, list[1], a)
	list, total, err = gs.ListGroups(ctx, tn.ID, store.Page{Limit: 1, Offset: 1})
	must(t, err)
	if total != 2 || len(list) != 1 || list[0].ID != a.ID {
		t.Fatalf("second page: total=%d %+v", total, list)
	}

	// An update writes the name, the description and updated_at only.
	up := *a
	up.Name, up.Description, up.CreatedAt, up.UpdatedAt = "a-renamed", "new", ts(time.Hour), ts(time.Hour)
	must(t, gs.UpdateGroup(ctx, &up, ts(0)))
	up.CreatedAt = a.CreatedAt
	got, err = gs.GetGroup(ctx, tn.ID, a.ID)
	must(t, err)
	sameGroup(t, got, &up)
	taken := up
	taken.Name = "b-team"
	wantErr(t, gs.UpdateGroup(ctx, &taken, time.Time{}), domain.ErrConflict)
	got, err = gs.GetGroup(ctx, tn.ID, a.ID)
	must(t, err)
	sameGroup(t, got, &up)
	must(t, gs.UpdateGroup(ctx, &up, time.Time{})) // its own name is not taken
	must(t, gs.CreateGroup(ctx, newGroup(tn.ID, "a-team", ts(0))))

	missing := newGroup(tn.ID, "missing", ts(0))
	_, err = gs.GetGroup(ctx, tn.ID, missing.ID)
	wantErr(t, err, domain.ErrNotFound)
	wantErr(t, gs.UpdateGroup(ctx, missing, time.Time{}), domain.ErrNotFound)
	wantErr(t, gs.DeleteGroup(ctx, tn.ID, missing.ID), domain.ErrNotFound)

	must(t, gs.DeleteGroup(ctx, tn.ID, a.ID))
	wantErr(t, gs.DeleteGroup(ctx, tn.ID, a.ID), domain.ErrNotFound)
	_, err = gs.GetGroup(ctx, tn.ID, a.ID)
	wantErr(t, err, domain.ErrNotFound)
	if _, total, err = gs.ListGroups(ctx, tn.ID, store.Page{Limit: 10}); err != nil || total != 2 {
		t.Fatalf("after the delete: total=%d, %v", total, err)
	}
	got, err = gs.GetGroup(ctx, other.ID, foreign.ID)
	must(t, err)
	sameGroup(t, got, foreign)

	// Four of five groups share a created_at, so a cursor falls among them.
	paged := f.tenant("paged")
	for i := range 5 {
		must(t, gs.CreateGroup(ctx, newGroup(paged.ID, fmt.Sprintf("g%d", i), ts(time.Duration(i/4)*time.Minute))))
	}
	groupPages(t, "groups", 5, func(p store.Page) ([]store.Cursor, int, error) {
		l, total, err := gs.ListGroups(ctx, paged.ID, p)
		return positions(l, func(x *domain.Group) store.Cursor { return store.Cursor{CreatedAt: x.CreatedAt, ID: x.ID} }), total, err
	})
}

func testGroupRoles(t *testing.T, f fixture) {
	gs := f.groups()
	tn := f.tenant("acme")
	g := f.group(tn.ID, "staff")
	writer := f.role(tn.ID, "writer", "doc:read", "doc:write")
	reader := f.role(tn.ID, "reader", "doc:read")
	audit := f.role(tn.ID, "audit")

	wantText(t, "roles of a new group", f.groupRoles(tn.ID, g.ID))
	wantText(t, "roles of an unknown group", f.groupRoles(tn.ID, "missing"))

	must(t, gs.AssignGroupRole(ctx, tn.ID, g.ID, writer.ID, ts(time.Minute)))
	must(t, gs.AssignGroupRole(ctx, tn.ID, g.ID, writer.ID, ts(time.Hour))) // idempotent
	wantText(t, "roles", f.groupRoles(tn.ID, g.ID), "writer[doc:read doc:write]")
	must(t, gs.AssignGroupRole(ctx, tn.ID, g.ID, reader.ID, ts(time.Minute)))
	must(t, gs.AssignGroupRole(ctx, tn.ID, g.ID, audit.ID, ts(time.Minute)))
	wantText(t, "roles", f.groupRoles(tn.ID, g.ID), "audit[]", "reader[doc:read]", "writer[doc:read doc:write]")

	wantErr(t, gs.AssignGroupRole(ctx, tn.ID, g.ID, "missing", ts(0)), domain.ErrNotFound)
	wantErr(t, gs.AssignGroupRole(ctx, tn.ID, "missing", writer.ID, ts(0)), domain.ErrNotFound)
	wantErr(t, gs.UnassignGroupRole(ctx, tn.ID, g.ID, "missing"), domain.ErrNotFound)
	wantErr(t, gs.UnassignGroupRole(ctx, tn.ID, "missing", writer.ID), domain.ErrNotFound)

	must(t, gs.UnassignGroupRole(ctx, tn.ID, g.ID, audit.ID))
	wantErr(t, gs.UnassignGroupRole(ctx, tn.ID, g.ID, audit.ID), domain.ErrNotFound)
	wantText(t, "roles", f.groupRoles(tn.ID, g.ID), "reader[doc:read]", "writer[doc:read doc:write]")

	got, err := gs.GetGroup(ctx, tn.ID, g.ID)
	must(t, err)
	sameGroup(t, got, g) // updated_at included

	// Writing the group keeps its roles.
	renamed := *g
	renamed.Name, renamed.UpdatedAt = "people", ts(time.Minute)
	must(t, gs.UpdateGroup(ctx, &renamed, time.Time{}))
	wantText(t, "roles after an update", f.groupRoles(tn.ID, g.ID), "reader[doc:read]", "writer[doc:read doc:write]")
}

func testGroupMembers(t *testing.T, f fixture) {
	gs := f.groups()
	tn := f.tenant("acme")
	b, a := f.group(tn.ID, "b-team"), f.group(tn.ID, "a-team")
	// Older users join later: the list goes by the user's created_at.
	var users []*domain.User
	for i := range 4 {
		u := &domain.User{ID: security.NewID(), TenantID: tn.ID, Email: fmt.Sprintf("u%d@example.com", i), Name: "N",
			PasswordHash: "h", Status: domain.StatusActive, CreatedAt: ts(time.Duration(i) * time.Minute), UpdatedAt: ts(0)}
		must(t, f.st.CreateUser(ctx, u))
		users = append(users, u)
	}
	outside := users[3]

	wantText(t, "members of a new group", f.members(tn.ID, b.ID))
	wantText(t, "members of an unknown group", f.members(tn.ID, "missing"))
	wantText(t, "groups of an unknown user", f.userGroups(tn.ID, "missing"))

	for i := 2; i >= 0; i-- {
		must(t, gs.AddGroupMember(ctx, tn.ID, b.ID, users[i].ID, ts(time.Hour-time.Duration(i)*time.Minute)))
	}
	must(t, gs.AddGroupMember(ctx, tn.ID, b.ID, users[0].ID, ts(2*time.Hour))) // idempotent
	wantText(t, "members", f.members(tn.ID, b.ID), "u2@example.com", "u1@example.com", "u0@example.com")
	wantText(t, "members of the other group", f.members(tn.ID, a.ID))

	page, total, err := gs.ListGroupMembers(ctx, tn.ID, b.ID, store.Page{Limit: 2, Offset: 1})
	must(t, err)
	if total != 3 || len(page) != 2 || page[0].ID != users[1].ID || page[1].ID != users[0].ID {
		t.Fatalf("page of members: total=%d %+v", total, page)
	}
	if page[0].Status != domain.StatusActive || page[0].TenantID != tn.ID || !page[0].CreatedAt.Equal(users[1].CreatedAt) {
		t.Fatalf("a member is not the full user: %+v", page[0])
	}

	must(t, gs.AddGroupMember(ctx, tn.ID, a.ID, users[0].ID, ts(3*time.Hour)))
	wantText(t, "groups of u0", f.userGroups(tn.ID, users[0].ID), "a-team", "b-team")
	wantText(t, "groups of u1", f.userGroups(tn.ID, users[1].ID), "b-team")
	wantText(t, "groups of the user outside", f.userGroups(tn.ID, outside.ID))
	groups, err := gs.ListUserGroups(ctx, tn.ID, users[0].ID)
	must(t, err)
	sameGroup(t, groups[0], a) // updated_at included
	sameGroup(t, groups[1], b)

	wantErr(t, gs.AddGroupMember(ctx, tn.ID, b.ID, "missing", ts(0)), domain.ErrNotFound)
	wantErr(t, gs.AddGroupMember(ctx, tn.ID, "missing", outside.ID, ts(0)), domain.ErrNotFound)
	wantErr(t, gs.RemoveGroupMember(ctx, tn.ID, b.ID, "missing"), domain.ErrNotFound)
	wantErr(t, gs.RemoveGroupMember(ctx, tn.ID, "missing", users[0].ID), domain.ErrNotFound)
	wantErr(t, gs.RemoveGroupMember(ctx, tn.ID, b.ID, outside.ID), domain.ErrNotFound)

	must(t, gs.RemoveGroupMember(ctx, tn.ID, b.ID, users[0].ID))
	wantErr(t, gs.RemoveGroupMember(ctx, tn.ID, b.ID, users[0].ID), domain.ErrNotFound)
	wantText(t, "members", f.members(tn.ID, b.ID), "u2@example.com", "u1@example.com")
	wantText(t, "groups of u0", f.userGroups(tn.ID, users[0].ID), "a-team")

	// Writing the user or the group keeps the membership.
	u := *users[0]
	u.Name, u.UpdatedAt = "Ada", ts(time.Hour)
	must(t, f.st.UpdateUser(ctx, &u, time.Time{}))
	renamed := *a
	renamed.Name = "a-renamed"
	must(t, gs.UpdateGroup(ctx, &renamed, time.Time{}))
	wantText(t, "groups of u0 after the updates", f.userGroups(tn.ID, users[0].ID), "a-renamed")

	// Every user shares a created_at, those outside the group too.
	crowd := f.group(tn.ID, "crowd")
	for i := range 8 {
		x := f.user(tn.ID, fmt.Sprintf("crowd%d@example.com", i))
		if i < 5 {
			must(t, gs.AddGroupMember(ctx, tn.ID, crowd.ID, x.ID, ts(0)))
		}
	}
	groupPages(t, "members", 5, func(p store.Page) ([]store.Cursor, int, error) {
		l, total, err := gs.ListGroupMembers(ctx, tn.ID, crowd.ID, p)
		return positions(l, func(x *domain.User) store.Cursor { return store.Cursor{CreatedAt: x.CreatedAt, ID: x.ID} }), total, err
	})
}

func testEffectiveUserRoles(t *testing.T, f fixture) {
	gs := f.groups()
	tn := f.tenant("acme")
	u, colleague := f.user(tn.ID, "ada@example.com"), f.user(tn.ID, "bob@example.com")
	direct := f.role(tn.ID, "direct", "x:read")
	both := f.role(tn.ID, "both", "x:read", "x:write")
	shared := f.role(tn.ID, "shared", "y:read")
	f.role(tn.ID, "unused", "z:read")
	b, a, empty, elsewhere := f.group(tn.ID, "b-team"), f.group(tn.ID, "a-team"), f.group(tn.ID, "empty"), f.group(tn.ID, "elsewhere")

	wantText(t, "roles of an unknown user", f.effective(tn.ID, "missing"))
	wantText(t, "roles of a user without any", f.effective(tn.ID, u.ID))

	must(t, f.st.AssignRole(ctx, tn.ID, u.ID, direct.ID, ts(0)))
	wantText(t, "a direct role", f.effective(tn.ID, u.ID), "direct[x:read] from direct")

	for _, g := range []*domain.Group{b, a} {
		must(t, gs.AssignGroupRole(ctx, tn.ID, g.ID, shared.ID, ts(0)))
		must(t, gs.AssignGroupRole(ctx, tn.ID, g.ID, both.ID, ts(0)))
	}
	must(t, gs.AssignGroupRole(ctx, tn.ID, elsewhere.ID, shared.ID, ts(0)))
	wantText(t, "before joining", f.effective(tn.ID, u.ID), "direct[x:read] from direct")
	for _, g := range []*domain.Group{b, a, empty} {
		must(t, gs.AddGroupMember(ctx, tn.ID, g.ID, u.ID, ts(0)))
	}
	must(t, f.st.AssignRole(ctx, tn.ID, u.ID, both.ID, ts(0)))
	wantText(t, "direct and group roles", f.effective(tn.ID, u.ID),
		"both[x:read x:write] from direct,a-team,b-team",
		"direct[x:read] from direct",
		"shared[y:read] from a-team,b-team")
	wantText(t, "roles of a user in no group", f.effective(tn.ID, colleague.ID))

	// The references hold the IDs of the groups they name.
	roles, err := gs.ListEffectiveUserRoles(ctx, tn.ID, u.ID)
	must(t, err)
	if refs := roles[2].Groups; refs[0] != (domain.GroupRef{ID: a.ID, Name: a.Name}) || refs[1] != (domain.GroupRef{ID: b.ID, Name: b.Name}) {
		t.Fatalf("group references %+v", refs)
	}

	// ListUserRoles still means the direct ones.
	list, err := f.st.ListUserRoles(ctx, tn.ID, u.ID)
	must(t, err)
	if len(list) != 2 || list[0].ID != both.ID || list[1].ID != direct.ID {
		t.Fatalf("direct roles = %+v", list)
	}

	// Each source can end alone, and changes are seen at once.
	must(t, f.st.UnassignRole(ctx, tn.ID, u.ID, both.ID))
	must(t, gs.RemoveGroupMember(ctx, tn.ID, b.ID, u.ID))
	must(t, gs.UnassignGroupRole(ctx, tn.ID, a.ID, shared.ID))
	must(t, f.st.SetRolePermissions(ctx, tn.ID, both.ID, []string{"x:write"}, ts(0), time.Time{}))
	wantText(t, "after the changes", f.effective(tn.ID, u.ID), "both[x:write] from a-team", "direct[x:read] from direct")
	must(t, gs.RemoveGroupMember(ctx, tn.ID, a.ID, u.ID))
	wantText(t, "after leaving", f.effective(tn.ID, u.ID), "direct[x:read] from direct")

	// Lists by name are in byte order: upper case before lower case, and
	// punctuation counts. A database's own collation can differ.
	sorted := []string{"9x", "Beta", "Zeta", "a-c", "a_b", "alpha"}
	tn2 := f.tenant("sorting")
	v := f.user(tn2.ID, "ada@example.com")
	var hub *domain.Group
	groups := map[string]*domain.Group{}
	for _, name := range []string{"alpha", "Zeta", "a_b", "9x", "a-c", "Beta"} {
		groups[name] = f.group(tn2.ID, name)
		must(t, gs.AddGroupMember(ctx, tn2.ID, groups[name].ID, v.ID, ts(0)))
		if hub == nil {
			hub = groups[name]
		}
		must(t, gs.AssignGroupRole(ctx, tn2.ID, hub.ID, f.role(tn2.ID, name).ID, ts(0)))
	}
	everywhere := f.role(tn2.ID, "Everywhere")
	for _, g := range groups {
		must(t, gs.AssignGroupRole(ctx, tn2.ID, g.ID, everywhere.ID, ts(0)))
	}
	wantText(t, "a user's groups", f.userGroups(tn2.ID, v.ID), sorted...)
	wantText(t, "a group's roles", f.groupRoles(tn2.ID, hub.ID),
		"9x[]", "Beta[]", "Everywhere[]", "Zeta[]", "a-c[]", "a_b[]", "alpha[]")
	wantText(t, "effective roles", f.effective(tn2.ID, v.ID),
		"9x[] from alpha", "Beta[] from alpha", "Everywhere[] from "+strings.Join(sorted, ","),
		"Zeta[] from alpha", "a-c[] from alpha", "a_b[] from alpha", "alpha[] from alpha")
}

// testGroupsStayInTheirTenant: no call made for one tenant reads, changes or
// uses a group, a role or a user of another.
func testGroupsStayInTheirTenant(t *testing.T, f fixture) {
	gs := f.groups()
	type side struct {
		tenant *domain.Tenant
		group  *domain.Group
		role   *domain.Role
		direct *domain.Role
		user   *domain.User
	}
	// Both sides use the same names, with a full set of relations each.
	build := func(slug string) side {
		tn := f.tenant(slug)
		s := side{tn, f.group(tn.ID, "staff"), f.role(tn.ID, "editor", "doc:"+slug), f.role(tn.ID, "auditor", "log:"+slug), f.user(tn.ID, slug+"@example.com")}
		must(t, f.st.AssignRole(ctx, tn.ID, s.user.ID, s.direct.ID, ts(0)))
		must(t, gs.AssignGroupRole(ctx, tn.ID, s.group.ID, s.role.ID, ts(0)))
		must(t, gs.AddGroupMember(ctx, tn.ID, s.group.ID, s.user.ID, ts(0)))
		return s
	}
	mine, theirs := build("one"), build("two")
	unchanged := func(what string) {
		t.Helper()
		for _, s := range []side{mine, theirs} {
			slug := s.tenant.Slug
			got, err := gs.GetGroup(ctx, s.tenant.ID, s.group.ID)
			if err != nil {
				t.Fatalf("%s: the group of tenant %s: %v", what, slug, err)
			}
			sameGroup(t, got, s.group)
			list, total, err := gs.ListGroups(ctx, s.tenant.ID, store.Page{Limit: 10})
			must(t, err)
			if total != 1 || len(list) != 1 || list[0].ID != s.group.ID {
				t.Fatalf("%s: tenant %s lists %d groups, want its own", what, slug, total)
			}
			wantText(t, what+": roles of the group of "+slug, f.groupRoles(s.tenant.ID, s.group.ID), "editor[doc:"+slug+"]")
			wantText(t, what+": members of the group of "+slug, f.members(s.tenant.ID, s.group.ID), slug+"@example.com")
			wantText(t, what+": groups of the user of "+slug, f.userGroups(s.tenant.ID, s.user.ID), "staff")
			wantText(t, what+": effective roles of the user of "+slug, f.effective(s.tenant.ID, s.user.ID),
				"auditor[log:"+slug+"] from direct", "editor[doc:"+slug+"] from staff")
		}
	}
	unchanged("at the start")

	id := mine.tenant.ID
	denied := func(what string, err error) {
		t.Helper()
		if !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("%s: got %v, want ErrNotFound", what, err)
		}
		unchanged(what)
	}
	_, err := gs.GetGroup(ctx, id, theirs.group.ID)
	denied("GetGroup", err)
	up := *theirs.group
	up.TenantID, up.Name = id, "taken-over"
	denied("UpdateGroup", gs.UpdateGroup(ctx, &up, time.Time{}))
	denied("DeleteGroup", gs.DeleteGroup(ctx, id, theirs.group.ID))
	denied("DeleteRole", f.st.DeleteRole(ctx, id, theirs.role.ID))
	denied("DeleteRole of a direct role", f.st.DeleteRole(ctx, id, theirs.direct.ID))
	denied("DeleteUser", f.st.DeleteUser(ctx, id, theirs.user.ID))

	// Every mix with at least one foreign ID.
	for _, g := range []side{mine, theirs} {
		for _, x := range []side{mine, theirs} {
			if g.tenant == mine.tenant && x.tenant == mine.tenant {
				continue
			}
			mix := fmt.Sprintf(" (group of %s, role or user of %s)", g.tenant.Slug, x.tenant.Slug)
			denied("AssignGroupRole"+mix, gs.AssignGroupRole(ctx, id, g.group.ID, x.role.ID, ts(time.Hour)))
			denied("UnassignGroupRole"+mix, gs.UnassignGroupRole(ctx, id, g.group.ID, x.role.ID))
			denied("AddGroupMember"+mix, gs.AddGroupMember(ctx, id, g.group.ID, x.user.ID, ts(time.Hour)))
			denied("RemoveGroupMember"+mix, gs.RemoveGroupMember(ctx, id, g.group.ID, x.user.ID))
		}
	}

	wantText(t, "ListGroupRoles of a foreign group", f.groupRoles(id, theirs.group.ID))
	wantText(t, "ListGroupMembers of a foreign group", f.members(id, theirs.group.ID))
	wantText(t, "ListUserGroups of a foreign user", f.userGroups(id, theirs.user.ID))
	wantText(t, "ListEffectiveUserRoles of a foreign user", f.effective(id, theirs.user.ID))
}

func testGroupDeletes(t *testing.T, f fixture) {
	gs := f.groups()
	tn := f.tenant("acme")
	u, colleague := f.user(tn.ID, "ada@example.com"), f.user(tn.ID, "bob@example.com")
	editor, viewer := f.role(tn.ID, "editor", "doc:write"), f.role(tn.ID, "viewer", "doc:read")
	staff, kept := f.group(tn.ID, "staff"), f.group(tn.ID, "kept")
	fill := func(g *domain.Group) {
		t.Helper()
		for _, r := range []*domain.Role{editor, viewer} {
			must(t, gs.AssignGroupRole(ctx, tn.ID, g.ID, r.ID, ts(0)))
		}
		for _, x := range []*domain.User{u, colleague} {
			must(t, gs.AddGroupMember(ctx, tn.ID, g.ID, x.ID, ts(0)))
		}
	}
	fill(staff)
	wantText(t, "effective roles", f.effective(tn.ID, u.ID), "editor[doc:write] from staff", "viewer[doc:read] from staff")

	// A deleted group gives nothing, and one with its name is a new one.
	must(t, gs.DeleteGroup(ctx, tn.ID, staff.ID))
	again := f.group(tn.ID, "staff")
	for _, g := range []*domain.Group{staff, again} {
		wantText(t, "roles after the delete", f.groupRoles(tn.ID, g.ID))
		wantText(t, "members after the delete", f.members(tn.ID, g.ID))
	}
	wantText(t, "groups of the member", f.userGroups(tn.ID, u.ID))
	wantText(t, "effective roles of the member", f.effective(tn.ID, u.ID))
	wantErr(t, gs.AssignGroupRole(ctx, tn.ID, staff.ID, editor.ID, ts(0)), domain.ErrNotFound)
	wantErr(t, gs.AddGroupMember(ctx, tn.ID, staff.ID, u.ID, ts(0)), domain.ErrNotFound)
	wantErr(t, gs.UnassignGroupRole(ctx, tn.ID, staff.ID, editor.ID), domain.ErrNotFound)
	wantErr(t, gs.RemoveGroupMember(ctx, tn.ID, staff.ID, u.ID), domain.ErrNotFound)

	// A deleted role is gone from the group, and one with its name is new.
	fill(kept)
	must(t, f.st.DeleteRole(ctx, tn.ID, editor.ID))
	f.role(tn.ID, "editor", "doc:write")
	wantText(t, "roles after deleting one", f.groupRoles(tn.ID, kept.ID), "viewer[doc:read]")
	wantText(t, "effective roles after deleting one", f.effective(tn.ID, u.ID), "viewer[doc:read] from kept")
	wantErr(t, gs.UnassignGroupRole(ctx, tn.ID, kept.ID, editor.ID), domain.ErrNotFound)

	// A deleted user is gone from the group, and one with the email is new.
	must(t, f.st.DeleteUser(ctx, tn.ID, u.ID))
	wantText(t, "members after deleting one", f.members(tn.ID, kept.ID), "bob@example.com")
	wantErr(t, gs.RemoveGroupMember(ctx, tn.ID, kept.ID, u.ID), domain.ErrNotFound)
	wantText(t, "groups of the deleted user", f.userGroups(tn.ID, u.ID))
	wantText(t, "effective roles of the deleted user", f.effective(tn.ID, u.ID))
	returned := f.user(tn.ID, "ada@example.com")
	wantText(t, "groups of a new user with the email", f.userGroups(tn.ID, returned.ID))
	wantText(t, "members", f.members(tn.ID, kept.ID), "bob@example.com")
	wantText(t, "effective roles of the other member", f.effective(tn.ID, colleague.ID), "viewer[doc:read] from kept")
}

// fillGroups creates n groups named prefix-0 and up.
func (f fixture) fillGroups(tenantID, prefix string, n int) []*domain.Group {
	f.t.Helper()
	out := make([]*domain.Group, n)
	for i := range out {
		out[i] = f.group(tenantID, fmt.Sprintf("%s-%d", prefix, i))
	}
	return out
}

func (f fixture) countGroups(tenantID string) int {
	f.t.Helper()
	_, total, err := f.groups().ListGroups(ctx, tenantID, store.Page{Limit: 1})
	must(f.t, err)
	return total
}

func testGroupLimits(t *testing.T, f fixture) {
	gs := f.groups()
	if domain.MaxGroupsPerTenant != 500 || domain.MaxRolesPerGroup != 50 || domain.MaxGroupsPerUser != 50 {
		t.Fatal("the limits are not 500 groups per tenant, 50 roles per group and 50 groups per user")
	}
	tn, other := f.tenant("acme"), f.tenant("beta")
	foreignRole, foreignGroup := f.role(other.ID, "foreign"), f.group(other.ID, "foreign")
	groups := f.fillGroups(tn.ID, "g", 500)

	t.Run("groups per tenant", func(t *testing.T) {
		f := fixture{t: t, st: f.st}
		wantErr(t, gs.CreateGroup(ctx, newGroup(tn.ID, "one-more", ts(0))), domain.ErrGroupLimitReached)
		// The limit is checked before the name, and after the tenant.
		wantErr(t, gs.CreateGroup(ctx, newGroup(tn.ID, "g-0", ts(0))), domain.ErrGroupLimitReached)
		wantErr(t, gs.CreateGroup(ctx, newGroup("no-such-tenant", "x", ts(0))), domain.ErrNotFound)
		if n := f.countGroups(tn.ID); n != 500 {
			t.Fatalf("%d groups, want 500", n)
		}
		must(t, gs.CreateGroup(ctx, newGroup(other.ID, "one-more", ts(0))))
		must(t, gs.DeleteGroup(ctx, tn.ID, groups[499].ID))
		must(t, gs.CreateGroup(ctx, newGroup(tn.ID, "one-more", ts(0))))
		wantErr(t, gs.CreateGroup(ctx, newGroup(tn.ID, "two-more", ts(0))), domain.ErrGroupLimitReached)
	})

	t.Run("roles per group", func(t *testing.T) {
		f := fixture{t: t, st: f.st}
		g, second := groups[0], groups[1]
		roles := make([]*domain.Role, 53)
		for i := range roles {
			roles[i] = f.role(tn.ID, fmt.Sprintf("r-%d", i))
		}
		for _, r := range roles[:50] {
			must(t, gs.AssignGroupRole(ctx, tn.ID, g.ID, r.ID, ts(0)))
		}
		count := func(want int) {
			t.Helper()
			if n := len(f.groupRoles(tn.ID, g.ID)); n != want {
				t.Fatalf("the group has %d roles, want %d", n, want)
			}
		}
		assign := func(r *domain.Role) error { return gs.AssignGroupRole(ctx, tn.ID, g.ID, r.ID, ts(0)) }
		wantErr(t, assign(roles[50]), domain.ErrGroupRoleLimitReached)
		must(t, assign(roles[7])) // already there: nothing is added
		// A role that is missing or in another tenant is not found, also at the limit.
		wantErr(t, gs.AssignGroupRole(ctx, tn.ID, g.ID, "missing", ts(0)), domain.ErrNotFound)
		wantErr(t, assign(foreignRole), domain.ErrNotFound)
		count(50)
		must(t, gs.AssignGroupRole(ctx, tn.ID, second.ID, roles[50].ID, ts(0))) // each group has its own

		must(t, gs.UnassignGroupRole(ctx, tn.ID, g.ID, roles[0].ID))
		must(t, assign(roles[50]))
		wantErr(t, assign(roles[51]), domain.ErrGroupRoleLimitReached)
		must(t, f.st.DeleteRole(ctx, tn.ID, roles[1].ID)) // a deleted role does not count
		must(t, assign(roles[51]))
		wantErr(t, assign(roles[52]), domain.ErrGroupRoleLimitReached)
		count(50)
	})

	t.Run("groups per user", func(t *testing.T) {
		f := fixture{t: t, st: f.st}
		u, colleague := f.user(tn.ID, "ada@example.com"), f.user(tn.ID, "bob@example.com")
		join := func(g *domain.Group) error { return gs.AddGroupMember(ctx, tn.ID, g.ID, u.ID, ts(0)) }
		for _, g := range groups[:50] {
			must(t, join(g))
		}
		count := func(want int) {
			t.Helper()
			if n := len(f.userGroups(tn.ID, u.ID)); n != want {
				t.Fatalf("the user is in %d groups, want %d", n, want)
			}
		}
		wantErr(t, join(groups[50]), domain.ErrUserGroupLimitReached)
		must(t, join(groups[7])) // already in it: nothing is added
		// A group that is missing or in another tenant is not found, also at the limit.
		wantErr(t, gs.AddGroupMember(ctx, tn.ID, "missing", u.ID, ts(0)), domain.ErrNotFound)
		wantErr(t, join(foreignGroup), domain.ErrNotFound)
		count(50)
		must(t, gs.AddGroupMember(ctx, tn.ID, groups[50].ID, colleague.ID, ts(0))) // each user has their own

		must(t, gs.RemoveGroupMember(ctx, tn.ID, groups[0].ID, u.ID))
		must(t, join(groups[50]))
		wantErr(t, join(groups[51]), domain.ErrUserGroupLimitReached)
		must(t, gs.DeleteGroup(ctx, tn.ID, groups[1].ID)) // a deleted group does not count
		must(t, join(groups[51]))
		wantErr(t, join(groups[52]), domain.ErrUserGroupLimitReached)
		count(50)
	})
}

// testGroupLimitRace: of 8 callers at once, exactly as many succeed as there
// are free places. One free place finds a gap between the count and the write;
// four find a store that gives up while there is still room. Several rounds,
// because one can miss either.
func testGroupLimitRace(t *testing.T, f fixture) {
	gs := f.groups()
	tn := f.tenant("acme")
	const callers, rounds = 8, 3
	at := func(add func(i int) error) []error {
		fns := make([]func() error, callers)
		for i := range fns {
			fns[i] = func() error { return add(i) }
		}
		return together(fns...)
	}
	race := func(t *testing.T, free int, full error, limit int, count func() int, add, remove func(i int) error) {
		t.Helper()
		for round := range rounds {
			var winners []int
			for i, err := range at(add) {
				if err == nil {
					winners = append(winners, i)
				} else if !errors.Is(err, full) {
					t.Fatalf("%d free places, round %d, caller %d: got %v, want nil or %v", free, round, i, err, full)
				}
			}
			if len(winners) != free {
				t.Fatalf("%d free places, round %d: %d callers got one", free, round, len(winners))
			}
			if n := count(); n != limit {
				t.Fatalf("%d free places, round %d: %d are stored, want %d", free, round, n, limit)
			}
			for _, i := range winners {
				must(t, remove(i))
			}
		}
	}
	// same: 8 callers add the same thing to the last place. It is there for
	// all of them, whoever wrote it.
	same := func(t *testing.T, limit int, count func() int, add, remove func(i int) error) {
		t.Helper()
		for round := range rounds {
			for i, err := range at(func(int) error { return add(0) }) {
				if err != nil {
					t.Fatalf("the same thing at once, round %d, caller %d: %v", round, i, err)
				}
			}
			if n := count(); n != limit {
				t.Fatalf("the same thing at once, round %d: %d are stored, want %d", round, n, limit)
			}
			must(t, remove(0))
		}
	}

	t.Run("creates with room", func(t *testing.T) {
		f := fixture{t: t, st: f.st}
		roomy := f.tenant("roomy")
		for round := range rounds {
			for i, err := range at(func(i int) error {
				return gs.CreateGroup(ctx, newGroup(roomy.ID, fmt.Sprintf("g-%d-%d", round, i), ts(0)))
			}) {
				if err != nil {
					t.Fatalf("round %d, caller %d: %v", round, i, err)
				}
			}
			if n := f.countGroups(roomy.ID); n != (round+1)*callers {
				t.Fatalf("round %d: %d groups are stored, want %d", round, n, (round+1)*callers)
			}
		}
	})

	// Each limit starts with one place left; 3 more are freed for the second race.
	groups := f.fillGroups(tn.ID, "g", domain.MaxGroupsPerTenant-1)
	t.Run("groups per tenant", func(t *testing.T) {
		f := fixture{t: t, st: f.st}
		var last [callers]*domain.Group
		count := func() int { return f.countGroups(tn.ID) }
		add := func(i int) error {
			last[i] = newGroup(tn.ID, fmt.Sprintf("last-%d", i), ts(0))
			return gs.CreateGroup(ctx, last[i])
		}
		remove := func(i int) error { return gs.DeleteGroup(ctx, tn.ID, last[i].ID) }
		race(t, 1, domain.ErrGroupLimitReached, domain.MaxGroupsPerTenant, count, add, remove)
		for _, g := range groups[len(groups)-3:] {
			must(t, gs.DeleteGroup(ctx, tn.ID, g.ID))
		}
		race(t, 4, domain.ErrGroupLimitReached, domain.MaxGroupsPerTenant, count, add, remove)
	})

	t.Run("roles per group", func(t *testing.T) {
		f := fixture{t: t, st: f.st}
		g := groups[0]
		roles := make([]*domain.Role, domain.MaxRolesPerGroup-1+callers)
		for i := range roles {
			roles[i] = f.role(tn.ID, fmt.Sprintf("r-%d", i))
		}
		count := func() int { return len(f.groupRoles(tn.ID, g.ID)) }
		add := func(i int) error { return gs.AssignGroupRole(ctx, tn.ID, g.ID, roles[i].ID, ts(0)) }
		remove := func(i int) error { return gs.UnassignGroupRole(ctx, tn.ID, g.ID, roles[i].ID) }
		for i := range roles[callers:] {
			must(t, add(callers+i))
		}
		race(t, 1, domain.ErrGroupRoleLimitReached, domain.MaxRolesPerGroup, count, add, remove)
		same(t, domain.MaxRolesPerGroup, count, add, remove)
		for i := range 3 {
			must(t, remove(callers+i))
		}
		race(t, 4, domain.ErrGroupRoleLimitReached, domain.MaxRolesPerGroup, count, add, remove)
	})

	t.Run("groups per user", func(t *testing.T) {
		f := fixture{t: t, st: f.st}
		u := f.user(tn.ID, "ada@example.com")
		count := func() int { return len(f.userGroups(tn.ID, u.ID)) }
		add := func(i int) error { return gs.AddGroupMember(ctx, tn.ID, groups[i].ID, u.ID, ts(0)) }
		remove := func(i int) error { return gs.RemoveGroupMember(ctx, tn.ID, groups[i].ID, u.ID) }
		for i := range domain.MaxGroupsPerUser - 1 {
			must(t, add(callers+i))
		}
		race(t, 1, domain.ErrUserGroupLimitReached, domain.MaxGroupsPerUser, count, add, remove)
		same(t, domain.MaxGroupsPerUser, count, add, remove)
		for i := range 3 {
			must(t, remove(callers+i))
		}
		race(t, 4, domain.ErrUserGroupLimitReached, domain.MaxGroupsPerUser, count, add, remove)
	})
}

// testGroupDeleteRace: assignments and memberships are added and removed while
// the group, the role or the user they name is deleted. Each call succeeds or
// finds something missing, so a deadlock that the database reports must not
// reach the caller. Whoever comes first, nothing of the deleted record is left.
func testGroupDeleteRace(t *testing.T, f fixture) {
	gs := f.groups()
	tn := f.tenant("acme")
	// The names of what is deleted start with "gone", and no others do.
	const adders, callers, deleters, rounds = 6, 8, 2, 5
	// Calls tend to start in order, so each race starts its deletes elsewhere.
	turn := 0
	race := func(t *testing.T, add, remove func(i int) error, del func() error) {
		t.Helper()
		var fns []func() error
		for range deleters {
			fns = append(fns, del)
		}
		for i := range callers {
			if i < adders {
				fns = append(fns, func() error { return add(i) })
			} else {
				must(t, add(i))
				fns = append(fns, func() error { return remove(i) })
			}
		}
		turn = (turn + deleters) % len(fns)
		fns = slices.Concat(fns[turn:], fns[:turn])
		deleted := false
		for i, err := range together(fns...) {
			call := (i + turn) % len(fns) // as numbered before the turn
			if err != nil && !errors.Is(err, domain.ErrNotFound) {
				t.Fatalf("call %d (first %d deletes, then %d adds and %d removals): got %v, want nil or ErrNotFound",
					call, deleters, adders, callers-adders, err)
			}
			deleted = deleted || call < deleters && err == nil
		}
		if !deleted {
			t.Fatal("no delete succeeded")
		}
	}
	noneGone := func(t *testing.T, what string, list []string) {
		t.Helper()
		if strings.Contains(strings.Join(list, " "), "gone") {
			t.Fatalf("%s still name what was deleted: %q", what, list)
		}
	}
	// lastPlace: a list that was one short of its limit before the race has
	// room for exactly one more after it.
	lastPlace := func(t *testing.T, full error, add, remove func(i int) error) {
		t.Helper()
		if err := add(0); err != nil {
			t.Fatalf("what was deleted still counts toward the limit: %v", err)
		}
		wantErr(t, add(1), full)
		must(t, remove(0))
	}

	// users[0] is in all of the first 49 groups, and groups[0] has all of the
	// first 49 roles. The last two of each are spare.
	groups := f.fillGroups(tn.ID, "g", domain.MaxGroupsPerUser+1)
	roles := make([]*domain.Role, domain.MaxRolesPerGroup+1)
	for i := range roles {
		roles[i] = f.role(tn.ID, fmt.Sprintf("r-%d", i))
	}
	users := make([]*domain.User, callers)
	for i := range users {
		users[i] = f.user(tn.ID, fmt.Sprintf("u%d@example.com", i))
	}
	for _, g := range groups[:domain.MaxGroupsPerUser-1] {
		must(t, gs.AddGroupMember(ctx, tn.ID, g.ID, users[0].ID, ts(0)))
	}
	for _, r := range roles[:domain.MaxRolesPerGroup-1] {
		must(t, gs.AssignGroupRole(ctx, tn.ID, groups[0].ID, r.ID, ts(0)))
	}

	t.Run("assign role and delete group", func(t *testing.T) {
		f := fixture{t: t, st: f.st}
		member := users[1]
		for round := range rounds {
			gone := f.group(tn.ID, fmt.Sprintf("gone-a%d", round))
			must(t, gs.AddGroupMember(ctx, tn.ID, gone.ID, member.ID, ts(0)))
			race(t, func(i int) error { return gs.AssignGroupRole(ctx, tn.ID, gone.ID, roles[i].ID, ts(0)) },
				func(i int) error { return gs.UnassignGroupRole(ctx, tn.ID, gone.ID, roles[i].ID) },
				func() error { return gs.DeleteGroup(ctx, tn.ID, gone.ID) })
			wantText(t, "roles of the deleted group", f.groupRoles(tn.ID, gone.ID))
			wantText(t, "groups of its member", f.userGroups(tn.ID, member.ID))
			wantText(t, "effective roles of its member", f.effective(tn.ID, member.ID))
		}
	})

	t.Run("assign role and delete role", func(t *testing.T) {
		f := fixture{t: t, st: f.st}
		spare := roles[domain.MaxRolesPerGroup-1:]
		for round := range rounds {
			gone := f.role(tn.ID, fmt.Sprintf("gone-%d", round))
			race(t, func(i int) error { return gs.AssignGroupRole(ctx, tn.ID, groups[i].ID, gone.ID, ts(0)) },
				func(i int) error { return gs.UnassignGroupRole(ctx, tn.ID, groups[i].ID, gone.ID) },
				func() error { return f.st.DeleteRole(ctx, tn.ID, gone.ID) })
			for _, g := range groups[:callers] {
				noneGone(t, "the roles of "+g.Name, f.groupRoles(tn.ID, g.ID))
			}
			noneGone(t, "the effective roles of a member", f.effective(tn.ID, users[0].ID))
			lastPlace(t, domain.ErrGroupRoleLimitReached,
				func(i int) error { return gs.AssignGroupRole(ctx, tn.ID, groups[0].ID, spare[i].ID, ts(0)) },
				func(i int) error { return gs.UnassignGroupRole(ctx, tn.ID, groups[0].ID, spare[i].ID) })
		}
	})

	t.Run("add member and delete group", func(t *testing.T) {
		f := fixture{t: t, st: f.st}
		spare := groups[domain.MaxGroupsPerUser-1:]
		for round := range rounds {
			gone := f.group(tn.ID, fmt.Sprintf("gone-b%d", round))
			must(t, gs.AssignGroupRole(ctx, tn.ID, gone.ID, roles[0].ID, ts(0)))
			race(t, func(i int) error { return gs.AddGroupMember(ctx, tn.ID, gone.ID, users[i].ID, ts(0)) },
				func(i int) error { return gs.RemoveGroupMember(ctx, tn.ID, gone.ID, users[i].ID) },
				func() error { return gs.DeleteGroup(ctx, tn.ID, gone.ID) })
			wantText(t, "members of the deleted group", f.members(tn.ID, gone.ID))
			for _, u := range users {
				noneGone(t, "the groups of "+u.Email, f.userGroups(tn.ID, u.ID))
				noneGone(t, "the effective roles of "+u.Email, f.effective(tn.ID, u.ID))
			}
			lastPlace(t, domain.ErrUserGroupLimitReached,
				func(i int) error { return gs.AddGroupMember(ctx, tn.ID, spare[i].ID, users[0].ID, ts(0)) },
				func(i int) error { return gs.RemoveGroupMember(ctx, tn.ID, spare[i].ID, users[0].ID) })
		}
	})

	t.Run("add member and delete user", func(t *testing.T) {
		f := fixture{t: t, st: f.st}
		for round := range rounds {
			gone := f.user(tn.ID, fmt.Sprintf("gone-%d@example.com", round))
			race(t, func(i int) error { return gs.AddGroupMember(ctx, tn.ID, groups[i].ID, gone.ID, ts(0)) },
				func(i int) error { return gs.RemoveGroupMember(ctx, tn.ID, groups[i].ID, gone.ID) },
				func() error { return f.st.DeleteUser(ctx, tn.ID, gone.ID) })
			wantText(t, "groups of the deleted user", f.userGroups(tn.ID, gone.ID))
			wantText(t, "effective roles of the deleted user", f.effective(tn.ID, gone.ID))
			for _, g := range groups[:callers] {
				noneGone(t, "the members of "+g.Name, f.members(tn.ID, g.ID))
			}
		}
	})
}

// groupPages walks a list of n items two at a time by cursor. The items must
// come newest first, ties by ID, each once, with the whole total on each page.
func groupPages(t *testing.T, what string, n int, list func(p store.Page) ([]store.Cursor, int, error)) {
	t.Helper()
	var walked []store.Cursor
	p := store.Page{Limit: 2}
	for len(walked) <= n {
		items, total, err := list(p)
		must(t, err)
		if total != n {
			t.Fatalf("%s: total = %d after %d items, want %d", what, total, len(walked), n)
		}
		if len(items) == 0 {
			break
		}
		walked = append(walked, items...)
		p.After = &walked[len(walked)-1]
	}
	if len(walked) != n {
		t.Fatalf("%s: walked %d items, want %d", what, len(walked), n)
	}
	for i := 1; i < n; i++ {
		a, b := walked[i-1], walked[i]
		if a.CreatedAt.Before(b.CreatedAt) || a.CreatedAt.Equal(b.CreatedAt) && a.ID >= b.ID {
			t.Fatalf("%s: item %d %+v is not after %+v", what, i, b, a)
		}
	}
}
