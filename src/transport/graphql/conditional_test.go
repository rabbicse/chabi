package graphqlapi_test

import (
	"strings"
	"testing"
)

func TestGraphQLETags(t *testing.T) {
	h := newHarness(t, nil)
	tid, client := h.tenant("acme")
	uid, access, _ := h.user(client, "ada@acme.test")
	root := func(q string, vars M) result {
		if vars == nil {
			vars = M{}
		}
		vars["t"] = tid
		return h.ok(h.gql(adminKey, q, vars))
	}
	tag := func(r result, path string) string {
		t.Helper()
		s := r.str(path)
		if len(s) < 4 || s[0] != '"' || s[len(s)-1] != '"' {
			t.Fatalf("%s = %q, want a strong entity tag", path, s)
		}
		return s
	}
	ten := root(`query($t: ID!) { tenant(id: $t) { etag } tenants { items { etag } } }`, nil)
	tt := tag(ten, "tenant.etag")
	if ten.str("tenants.items.0.etag") != tt {
		t.Fatalf("list item etag differs from the single read: %s", ten.Raw)
	}
	u := root(`query($t: ID!, $u: ID!) { user(tenantId: $t, id: $u) { etag } users(tenantId: $t) { items { etag } } }`, M{"u": uid})
	ut := tag(u, "user.etag")
	if u.str("users.items.0.etag") != ut {
		t.Fatalf("user list etag: %s", u.Raw)
	}
	roles := root(`query($t: ID!) { roles(tenantId: $t) { items { id etag } } }`, nil)
	rid := roles.str("roles.items.0.id")
	rt := tag(roles, "roles.items.0.etag")
	one := root(`query($t: ID!, $r: ID!) { role(tenantId: $t, id: $r) { etag } }`, M{"r": rid})
	if one.str("role.etag") != rt {
		t.Fatalf("role etag differs between list and read")
	}
	root(`query($t: ID!) { applications(tenantId: $t) { items { etag } } }`, nil)

	// A group's tag is the same in every answer, changes with the group, and
	// does not change with its roles or members.
	made := root(createGroup, M{"n": "support"})
	gid, gt := made.str("createGroup.id"), tag(made, "createGroup.etag")
	root(addGroupMember, M{"g": gid, "u": uid})
	root(assignGroupRole, M{"g": gid, "r": rid})
	for path, r := range map[string]result{"group.etag": root(getGroup, M{"g": gid}), "groups.items.0.etag": root(listGroups, nil), "userGroups.0.etag": root(userGroups, M{"u": uid})} {
		if tag(r, path) != gt {
			t.Fatalf("%s is not the tag of the create: %s", path, r.Raw)
		}
	}
	changed := tag(root(updateGroup, M{"g": gid, "d": "x"}), "updateGroup.etag")
	if changed == gt || tag(root(getGroup, M{"g": gid}), "group.etag") != changed {
		t.Fatal("the group's tag did not change with the group")
	}
	root(deleteGroup, M{"g": gid}) // it gave ada the role that makeAdmin gives below

	// A change changes the tag; the same tag again means no change.
	upd := root(`mutation($t: ID!) { updateTenant(id: $t, name: "Acme 2") { etag } }`, nil)
	if tag(upd, "updateTenant.etag") == tt {
		t.Fatal("tenant etag did not change with the tenant")
	}

	// me carries the profile tag, which changes when a role is assigned.
	me1 := h.ok(h.gql(access, `{ me { etag user { etag } } }`, nil))
	pt := tag(me1, "me.etag")
	if pt == me1.str("me.user.etag") {
		t.Fatal("profile etag equals the user etag; it must cover roles and permissions")
	}
	h.makeAdmin(tid, uid)
	me2 := h.ok(h.gql(access, `{ me { etag } }`, nil))
	if me2.str("me.etag") == pt {
		t.Fatal("profile etag did not change when a role was assigned")
	}
}

func TestGraphQLIfMatch(t *testing.T) {
	h := newHarness(t, nil)
	tid, client := h.tenant("acme")
	uid, access, _ := h.user(client, "ada@acme.test")
	root := func(q string, vars M) result {
		if vars == nil {
			vars = M{}
		}
		vars["t"] = tid
		return h.gql(adminKey, q, vars)
	}
	const stale = `"0000000000000000000000000000000000000000000000000000000000000000"`

	// tenant
	tag := h.ok(root(`query($t: ID!) { tenant(id: $t) { etag } }`, nil)).str("tenant.etag")
	h.fails(root(`mutation($t: ID!, $m: String) { updateTenant(id: $t, name: "x", ifMatch: $m) { name } }`, M{"m": stale}), "precondition_failed")
	got := h.ok(root(`mutation($t: ID!, $m: String) { updateTenant(id: $t, name: "x", ifMatch: $m) { name etag } }`, M{"m": tag}))
	if got.str("updateTenant.etag") == tag {
		t.Fatal("tag unchanged by update")
	}
	h.fails(root(`mutation($t: ID!, $m: String) { updateTenant(id: $t, name: "y", ifMatch: $m) { name } }`, M{"m": tag}), "precondition_failed")
	h.ok(root(`mutation($t: ID!) { updateTenant(id: $t, name: "z", ifMatch: "*") { name } }`, nil))
	bad := h.fails(root(`mutation($t: ID!) { updateTenant(id: $t, name: "z", ifMatch: "garbage") { name } }`, nil), "validation_failed")
	if bad.Errors[0].Extensions.Details["if_match"] == "" {
		t.Fatalf("no if_match detail: %s", bad.Raw)
	}

	// user, role, role permissions, application
	ut := h.ok(root(`query($t: ID!, $u: ID!) { user(tenantId: $t, id: $u) { etag } }`, M{"u": uid})).str("user.etag")
	h.fails(root(`mutation($t: ID!, $u: ID!) { updateUser(tenantId: $t, id: $u, name: "n", ifMatch: "`+stale[1:len(stale)-1]+`") { id } }`, M{"u": uid}), "validation_failed")
	h.fails(root(`mutation($t: ID!, $u: ID!, $m: String) { updateUser(tenantId: $t, id: $u, name: "n", ifMatch: $m) { id } }`, M{"u": uid, "m": stale}), "precondition_failed")
	h.ok(root(`mutation($t: ID!, $u: ID!, $m: String) { updateUser(tenantId: $t, id: $u, name: "n", ifMatch: $m) { id } }`, M{"u": uid, "m": ut}))

	r := h.ok(root(`mutation($t: ID!) { createRole(tenantId: $t, name: "ops") { id etag } }`, nil))
	rid, rt := r.str("createRole.id"), r.str("createRole.etag")
	h.fails(root(`mutation($t: ID!, $r: ID!, $m: String) { updateRole(tenantId: $t, id: $r, description: "d", ifMatch: $m) { id } }`, M{"r": rid, "m": stale}), "precondition_failed")
	h.fails(root(`mutation($t: ID!, $r: ID!, $m: String) { setRolePermissions(tenantId: $t, id: $r, permissions: [], ifMatch: $m) { id } }`, M{"r": rid, "m": stale}), "precondition_failed")
	h.ok(root(`mutation($t: ID!, $r: ID!, $m: String) { setRolePermissions(tenantId: $t, id: $r, permissions: [], ifMatch: $m) { id } }`, M{"r": rid, "m": rt}))

	a := h.ok(root(`mutation($t: ID!) { createApplication(tenantId: $t, input: {name: "x"}) { application { id etag } } }`, nil))
	aid := a.str("createApplication.application.id")
	h.fails(root(`mutation($t: ID!, $a: ID!, $m: String) { updateApplication(tenantId: $t, id: $a, input: {name: "x2"}, ifMatch: $m) { id } }`, M{"a": aid, "m": stale}), "precondition_failed")
	h.ok(root(`mutation($t: ID!, $a: ID!, $m: String) { updateApplication(tenantId: $t, id: $a, input: {name: "x2"}, ifMatch: $m) { id } }`, M{"a": aid, "m": a.str("createApplication.application.etag")}))

	// group
	g := h.ok(root(createGroup, M{"n": "support"}))
	gid, gt := g.str("createGroup.id"), g.str("createGroup.etag")
	h.fails(root(updateGroup, M{"g": gid, "d": "x", "m": stale}), "precondition_failed")
	next := h.ok(root(updateGroup, M{"g": gid, "d": "x", "m": gt})).str("updateGroup.etag")
	h.fails(root(updateGroup, M{"g": gid, "d": "y", "m": gt}), "precondition_failed")
	h.fails(root(updateGroup, M{"g": gid, "d": "y", "m": "garbage"}), "validation_failed")
	if r := h.ok(root(getGroup, M{"g": gid})); r.str("group.description") != "x" || r.str("group.etag") != next {
		t.Fatalf("a refused update changed the group: %s", r.Raw)
	}
	h.ok(root(updateGroup, M{"g": gid, "d": "y", "m": "*"}))

	// updateMe compares against the profile tag.
	pt := h.ok(h.gql(access, `{ me { etag } }`, nil)).str("me.etag")
	h.fails(h.gql(access, `mutation($m: String) { updateMe(name: "Z", ifMatch: $m) { name } }`, M{"m": stale}), "precondition_failed")
	up := h.ok(h.gql(access, `mutation($m: String) { updateMe(name: "Z", ifMatch: $m) { name etag } }`, M{"m": pt}))
	if up.str("updateMe.etag") != h.ok(h.gql(access, `{ me { etag } }`, nil)).str("me.etag") {
		t.Fatalf("updateMe etag is not the profile tag: %s", up.Raw)
	}
	// the user tag is not the profile tag
	h.fails(h.gql(access, `mutation($m: String) { updateMe(name: "Q", ifMatch: $m) { name } }`, M{"m": ut}), "precondition_failed")

}

func TestGraphQLIdentityProviderConditions(t *testing.T) {
	h := newSocialHarness(t, true, nil)
	const stale = `"0000000000000000000000000000000000000000000000000000000000000000"`
	const set = `mutation($t: ID!, $m: String, $n: String) {
		setIdentityProvider(tenantId: $t, provider: "google", input: {clientId: "id", clientSecret: "s", enabled: true}, ifMatch: $m, ifNoneMatch: $n) { etag }
	}`
	vars := func(m, n any) M { return M{"t": h.tenantID, "m": m, "n": n} }
	// ifMatch on a provider that does not exist fails; "*" creates only once.
	h.fails(h.gql(adminKey, set, vars(stale, nil)), "precondition_failed")
	first := h.ok(h.gql(adminKey, set, vars(nil, "*")))
	h.fails(h.gql(adminKey, set, vars(nil, "*")), "precondition_failed")
	tag := first.str("setIdentityProvider.etag")
	listed := h.ok(h.gql(adminKey, `query($t: ID!) { identityProviders(tenantId: $t) { etag } }`, M{"t": h.tenantID}))
	if listed.str("identityProviders.0.etag") != tag {
		t.Fatalf("listed etag differs: %s", listed.Raw)
	}
	h.fails(h.gql(adminKey, set, vars(stale, nil)), "precondition_failed")
	h.ok(h.gql(adminKey, set, vars(tag, nil)))
}

func TestGraphQLIdempotencyKey(t *testing.T) {
	h := newHarness(t, nil)
	tid, _ := h.tenant("acme")
	root := func(q string, vars M) result {
		if vars == nil {
			vars = M{}
		}
		vars["t"] = tid
		return h.gql(adminKey, q, vars)
	}
	const create = `mutation($t: ID!, $name: String!, $k: String) {
		createApplication(tenantId: $t, input: {name: $name}, idempotencyKey: $k) { application { id } clientSecret replayed }
	}`
	first := h.ok(root(create, M{"name": "idem", "k": "key-1"}))
	if first.at("createApplication.replayed") != false || first.str("createApplication.clientSecret") == "" {
		t.Fatalf("first: %s", first.Raw)
	}
	again := h.ok(root(create, M{"name": "idem", "k": "key-1"}))
	if again.at("createApplication.replayed") != true || again.at("createApplication.clientSecret") != nil ||
		again.str("createApplication.application.id") != first.str("createApplication.application.id") {
		t.Fatalf("replay: %s", again.Raw)
	}
	h.fails(root(create, M{"name": "other", "k": "key-1"}), "idempotency_key_reused")
	// without a key, nothing is replayed
	h.fails(root(create, M{"name": "idem"}), "name_taken")

	// the other creates
	for _, c := range []string{
		`createTenant(slug: "idem", name: "I", idempotencyKey: "k-t") { id etag }`,
		`createUser(tenantId: $t, email: "i@x.test", password: "correct horse battery", idempotencyKey: "k-u") { id etag }`,
		`createPermission(tenantId: $t, name: "p:read", idempotencyKey: "k-p") { id }`,
		`createRole(tenantId: $t, name: "idem", idempotencyKey: "k-r") { id etag }`,
		`createUserField(tenantId: $t, name: "idem", label: "I", type: "string", idempotencyKey: "k-f") { id etag }`,
	} {
		head := "mutation($t: ID!)"
		if !strings.Contains(c, "$t") {
			head = "mutation"
		}
		r := h.ok(h.gql(adminKey, head+` { a: `+c+` b: `+c+` }`, M{"t": tid}))
		if r.str("a.id") != r.str("b.id") {
			t.Fatalf("%s: not replayed: %s", c, r.Raw)
		}
	}
}

func TestGraphQLEmptyPreconditionArguments(t *testing.T) {
	h := newHarness(t, nil)
	tid, _ := h.tenant("acme")
	cases := []struct{ q, field string }{
		{`mutation($t: ID!) { updateTenant(id: $t, name: "x", ifMatch: "") { id } }`, "if_match"},
		{`mutation($t: ID!) { updateTenant(id: $t, name: "x", ifMatch: "  ") { id } }`, "if_match"},
		{`mutation($t: ID!) { setIdentityProvider(tenantId: $t, provider: "github", input: {}, ifNoneMatch: "") { etag } }`, "if_none_match"},
		{`mutation($t: ID!) { createRole(tenantId: $t, name: "r", idempotencyKey: "") { id } }`, "idempotency_key"},
		{`mutation($t: ID!) { createUserField(tenantId: $t, name: "f", label: "F", type: "string", idempotencyKey: "") { id } }`, "idempotency_key"},
		{`mutation($t: ID!) { updateGroup(tenantId: $t, id: "any", name: "g", ifMatch: "") { id } }`, "if_match"},
	}
	for _, c := range cases {
		r := h.fails(h.gql(adminKey, c.q, M{"t": tid}), "validation_failed")
		if r.Errors[0].Extensions.Details[c.field] == "" {
			t.Errorf("%s: no %s detail: %s", c.q, c.field, r.Raw)
		}
	}
	// null is absent
	h.ok(h.gql(adminKey, `mutation($t: ID!) { updateTenant(id: $t, name: "x", ifMatch: null) { id } }`, M{"t": tid}))
}
