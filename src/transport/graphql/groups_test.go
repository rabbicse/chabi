package graphqlapi_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
)

const (
	groupFields = `id tenantId name description createdAt updatedAt etag`

	createGroup = `mutation($t: ID!, $n: String!, $d: String) { createGroup(tenantId: $t, name: $n, description: $d) { ` + groupFields + ` } }`
	listGroups  = `query($t: ID!, $limit: Int, $offset: Int, $cursor: String) {
		groups(tenantId: $t, limit: $limit, offset: $offset, cursor: $cursor) { items { ` + groupFields + ` } total limit offset nextCursor } }`
	getGroup    = `query($t: ID!, $g: ID!) { group(tenantId: $t, id: $g) { ` + groupFields + ` } }`
	updateGroup = `mutation($t: ID!, $g: ID!, $n: String, $d: String, $m: String) {
		updateGroup(tenantId: $t, id: $g, name: $n, description: $d, ifMatch: $m) { ` + groupFields + ` } }`
	deleteGroup = `mutation($t: ID!, $g: ID!) { deleteGroup(tenantId: $t, id: $g) }`

	groupRoles        = `query($t: ID!, $g: ID!) { groupRoles(tenantId: $t, groupId: $g) { id tenantId name permissions etag } }`
	assignGroupRole   = `mutation($t: ID!, $g: ID!, $r: ID!) { assignGroupRole(tenantId: $t, groupId: $g, roleId: $r) }`
	unassignGroupRole = `mutation($t: ID!, $g: ID!, $r: ID!) { unassignGroupRole(tenantId: $t, groupId: $g, roleId: $r) }`

	groupMembers = `query($t: ID!, $g: ID!, $limit: Int, $offset: Int, $cursor: String) {
		groupMembers(tenantId: $t, groupId: $g, limit: $limit, offset: $offset, cursor: $cursor) { items { id email } total limit offset nextCursor } }`
	addGroupMember    = `mutation($t: ID!, $g: ID!, $u: ID!) { addGroupMember(tenantId: $t, groupId: $g, userId: $u) }`
	removeGroupMember = `mutation($t: ID!, $g: ID!, $u: ID!) { removeGroupMember(tenantId: $t, groupId: $g, userId: $u) }`
	userGroups        = `query($t: ID!, $u: ID!) { userGroups(tenantId: $t, userId: $u) { ` + groupFields + ` } }`

	userPermissions = `query($t: ID!, $u: ID!) { effectivePermissions(tenantId: $t, userId: $u) {
		permission reserved roles { id name direct groups { id name } } } }`
)

// size is the length of the list at path; -1 when there is none, so that null
// is not taken for an empty list.
func (r result) size(path string) int {
	l, ok := r.at(path).([]any)
	if !ok {
		return -1
	}
	return len(l)
}

// group creates a group as root and returns its ID.
func (h *harness) group(tenantID, name string) string {
	h.t.Helper()
	return h.ok(h.gql(adminKey, createGroup, M{"t": tenantID, "n": name})).str("createGroup.id")
}

func TestGroupsOverGraphQL(t *testing.T) {
	h := newHarness(t, nil)
	tid, client := h.tenant("acme")
	uid, access, _ := h.user(client, "ada@example.com")
	root := func(q string, kv ...any) result {
		t.Helper()
		v := M{"t": tid}
		for i := 0; i < len(kv); i += 2 {
			v[kv[i].(string)] = kv[i+1]
		}
		return h.gql(adminKey, q, v)
	}
	isTrue := func(r result, field string) {
		t.Helper()
		if h.ok(r).at(field) != true {
			t.Fatalf("%s: %s", field, r.Raw)
		}
	}

	// The group itself.
	if r := h.ok(root(listGroups)); r.size("groups.items") != 0 || r.num("groups.total") != 0 {
		t.Fatalf("no groups yet: %s", r.Raw)
	}
	made := h.ok(root(createGroup, "n", "support", "d", "First line"))
	gid := made.str("createGroup.id")
	if made.str("createGroup.tenantId") != tid || made.str("createGroup.name") != "support" || made.str("createGroup.description") != "First line" ||
		made.str("createGroup.createdAt") == "" || made.str("createGroup.updatedAt") == "" || made.str("createGroup.etag") == "" {
		t.Fatalf("create: %s", made.Raw)
	}
	got, list := h.ok(root(getGroup, "g", gid)), h.ok(root(listGroups))
	if list.num("groups.total") != 1 || list.num("groups.limit") == 0 || list.num("groups.offset") != 0 || list.at("groups.nextCursor") != nil {
		t.Fatalf("list: %s", list.Raw)
	}
	for _, f := range []string{"id", "tenantId", "name", "description", "createdAt", "updatedAt", "etag"} {
		want := made.str("createGroup." + f)
		if got.str("group."+f) != want || list.str("groups.items.0."+f) != want {
			t.Fatalf("%s is not %q in both\nget: %s\nlist: %s", f, want, got.Raw, list.Raw)
		}
	}
	if r := h.ok(root(createGroup, "n", "plain")); r.at("createGroup.description") != "" {
		t.Fatalf("without a description: %s", r.Raw)
	}
	h.fails(root(createGroup, "n", "support"), "name_taken")
	h.fails(root(createGroup, "n", "not a name"), "validation_failed")
	h.fails(root(updateGroup, "g", gid, "n", "plain"), "name_taken")
	// An argument left out keeps its value; an empty description clears it.
	if r := h.ok(root(updateGroup, "g", gid, "n", "helpdesk")); r.str("updateGroup.name") != "helpdesk" || r.str("updateGroup.description") != "First line" {
		t.Fatalf("new name: %s", r.Raw)
	}
	if r := h.ok(root(updateGroup, "g", gid, "d", "")); r.str("updateGroup.name") != "helpdesk" || r.str("updateGroup.description") != "" {
		t.Fatalf("no description: %s", r.Raw)
	}

	// Roles and members, each assigned twice: a repeat succeeds.
	h.ok(root(`mutation($t: ID!) { createPermission(tenantId: $t, name: "orders:read") { id } }`))
	rid := h.ok(root(`mutation($t: ID!) { createRole(tenantId: $t, name: "reader", permissions: ["orders:read"]) { id } }`)).str("createRole.id")
	if root(groupRoles, "g", gid).size("groupRoles") != 0 || root(groupMembers, "g", gid).size("groupMembers.items") != 0 || root(userGroups, "u", uid).size("userGroups") != 0 {
		t.Fatal("a new group has roles or members, or an empty list is null")
	}
	for range 2 {
		isTrue(root(assignGroupRole, "g", gid, "r", rid), "assignGroupRole")
		isTrue(root(addGroupMember, "g", gid, "u", uid), "addGroupMember")
	}
	if r := h.ok(root(groupRoles, "g", gid)); r.size("groupRoles") != 1 || r.str("groupRoles.0.id") != rid || r.str("groupRoles.0.name") != "reader" ||
		r.str("groupRoles.0.permissions.0") != "orders:read" || r.str("groupRoles.0.tenantId") != tid || r.str("groupRoles.0.etag") == "" {
		t.Fatalf("groupRoles: %s", r.Raw)
	}
	if r := h.ok(root(groupMembers, "g", gid)); r.size("groupMembers.items") != 1 || r.num("groupMembers.total") != 1 ||
		r.str("groupMembers.items.0.id") != uid || r.str("groupMembers.items.0.email") != "ada@example.com" {
		t.Fatalf("groupMembers: %s", r.Raw)
	}
	if r := h.ok(root(userGroups, "u", uid)); r.size("userGroups") != 1 || r.str("userGroups.0.id") != gid || r.str("userGroups.0.name") != "helpdesk" {
		t.Fatalf("userGroups: %s", r.Raw)
	}

	// The member has the role, and the administrator sees where it is from.
	source := func(direct bool, groups int) {
		t.Helper()
		r := h.ok(root(userPermissions, "u", uid))
		const at = "effectivePermissions.0.roles.0."
		if r.size("effectivePermissions") != 1 || r.str("effectivePermissions.0.permission") != "orders:read" || r.size("effectivePermissions.0.roles") != 1 ||
			r.str(at+"id") != rid || r.str(at+"name") != "reader" || r.at(at+"direct") != direct || r.size(at+"groups") != groups {
			t.Fatalf("want direct %v and %d groups: %s", direct, groups, r.Raw)
		}
		if groups == 1 && (r.str(at+"groups.0.id") != gid || r.str(at+"groups.0.name") != "helpdesk") {
			t.Fatalf("the group is not named: %s", r.Raw)
		}
	}
	source(false, 1)
	if r := h.ok(h.gql(access, `{ me { roles permissions } }`, nil)); r.at("me.roles.0") != "reader" || r.at("me.permissions.0") != "orders:read" {
		t.Fatalf("me: %s", r.Raw)
	}
	// userRoles is the direct assignments only.
	const userRoles = `query($t: ID!, $u: ID!) { userRoles(tenantId: $t, userId: $u) { id } }`
	if r := h.ok(root(userRoles, "u", uid)); r.size("userRoles") != 0 {
		t.Fatalf("userRoles shows a role of a group: %s", r.Raw)
	}
	h.ok(root(`mutation($t: ID!, $u: ID!, $r: ID!) { assignRole(tenantId: $t, userId: $u, roleId: $r) }`, "u", uid, "r", rid))
	source(true, 1)
	isTrue(root(removeGroupMember, "g", gid, "u", uid), "removeGroupMember")
	source(true, 0)
	h.fails(root(removeGroupMember, "g", gid, "u", uid), "not_found")

	// An application's roles are always direct.
	app := h.ok(root(`query($t: ID!) { applications(tenantId: $t) { items { id } } }`)).str("applications.items.0.id")
	h.ok(root(assignAppRole, "a", app, "r", rid))
	r := h.ok(root(`query($t: ID!, $a: ID!) { applicationEffectivePermissions(tenantId: $t, applicationId: $a) { roles { id direct groups { id } } } }`, "a", app))
	if r.str("applicationEffectivePermissions.0.roles.0.id") != rid || r.at("applicationEffectivePermissions.0.roles.0.direct") != true ||
		r.size("applicationEffectivePermissions.0.roles.0.groups") != 0 {
		t.Fatalf("application: %s", r.Raw)
	}

	isTrue(root(unassignGroupRole, "g", gid, "r", rid), "unassignGroupRole")
	h.fails(root(unassignGroupRole, "g", gid, "r", rid), "not_found")

	// Unknown IDs, and a group that is gone.
	h.fails(root(assignGroupRole, "g", gid, "r", "unknown"), "not_found")
	h.fails(root(addGroupMember, "g", gid, "u", "unknown"), "not_found")
	h.fails(root(userGroups, "u", "unknown"), "not_found")
	isTrue(root(deleteGroup, "g", gid), "deleteGroup")
	for _, q := range []string{getGroup, updateGroup, deleteGroup, groupRoles, groupMembers} {
		h.fails(root(q, "g", gid), "not_found")
	}
	for _, q := range []string{assignGroupRole, unassignGroupRole} {
		h.fails(root(q, "g", gid, "r", rid), "not_found")
	}
	for _, q := range []string{addGroupMember, removeGroupMember} {
		h.fails(root(q, "g", gid, "u", uid), "not_found")
	}
}

// The three limits reach the client under the codes that REST and gRPC use.
func TestGroupLimitCodes(t *testing.T) {
	h := newHarness(t, nil)
	tid, client := h.tenant("acme")
	uid, _, _ := h.user(client, "ada@example.com")
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	first := h.group(tid, "first")
	spareRole, err := h.env.Svc.CreateRole(ctx, tid, "spare", "", nil, service.Meta{})
	must(err)
	for i := range domain.MaxRolesPerGroup {
		r, err := h.env.Svc.CreateRole(ctx, tid, fmt.Sprintf("r%d", i), "", nil, service.Meta{})
		must(err)
		must(h.env.Svc.AssignGroupRole(ctx, tid, first, r.ID, service.Meta{}))
	}
	h.fails(h.gql(adminKey, assignGroupRole, M{"t": tid, "g": first, "r": spareRole.ID}), "group_role_limit_reached")

	for i := range domain.MaxGroupsPerTenant - 1 {
		g, err := h.env.Svc.CreateGroup(ctx, tid, fmt.Sprintf("g%d", i), "", service.Meta{})
		must(err)
		if i < domain.MaxGroupsPerUser {
			must(h.env.Svc.AddGroupMember(ctx, tid, g.ID, uid, service.Meta{}))
		}
	}
	h.fails(h.gql(adminKey, addGroupMember, M{"t": tid, "g": first, "u": uid}), "user_group_limit_reached")
	h.fails(h.gql(adminKey, createGroup, M{"t": tid, "n": "one-more"}), "group_limit_reached")
}

// createGroup takes no key: a retry finds the name taken, so it cannot make a
// second group.
func TestCreateGroupTakesNoIdempotencyKey(t *testing.T) {
	h := newHarness(t, nil)
	tid, _ := h.tenant("acme")
	r := h.gql(adminKey, `mutation($t: ID!) { createGroup(tenantId: $t, name: "g", idempotencyKey: "k") { id } }`, M{"t": tid})
	if len(r.Errors) == 0 || r.Errors[0].Extensions.Code != "invalid_query" || r.Data != nil {
		t.Fatalf("got %s, want invalid_query", r.Raw)
	}
	if l := h.ok(h.gql(adminKey, listGroups, M{"t": tid})); l.num("groups.total") != 0 {
		t.Fatalf("a refused create made a group: %s", l.Raw)
	}
}
