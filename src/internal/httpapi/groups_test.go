package httpapi_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/httpapi"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

// fullStore is a store in which every limit on groups is reached while full is
// set.
type fullStore struct {
	store.Store
	full bool
}

func (s *fullStore) CreateGroup(ctx context.Context, g *domain.Group) error {
	if s.full {
		return domain.ErrGroupLimitReached
	}
	return s.Store.CreateGroup(ctx, g)
}

func (s *fullStore) AssignGroupRole(ctx context.Context, tenantID, groupID, roleID string, at time.Time) error {
	if s.full {
		return domain.ErrGroupRoleLimitReached
	}
	return s.Store.AssignGroupRole(ctx, tenantID, groupID, roleID, at)
}

func (s *fullStore) AddGroupMember(ctx context.Context, tenantID, groupID, userID string, at time.Time) error {
	if s.full {
		return domain.ErrUserGroupLimitReached
	}
	return s.Store.AddGroupMember(ctx, tenantID, groupID, userID, at)
}

type named struct {
	ID          string
	Name        string
	Email       string
	Permissions []string
}

func TestGroupsOverREST(t *testing.T) {
	st := &fullStore{Store: memory.New()}
	env := testutil.NewEnv(t, st, nil)
	srv := httptest.NewServer(httpapi.New(env.Svc, httpapi.Config{AdminKey: adminKey, Version: "test"}, testutil.Logger()))
	t.Cleanup(srv.Close)
	h := &harness{t: t, env: env, srv: srv}

	tid, client := h.tenant("acme")
	base := "/api/v1/tenants/" + tid
	admin, access, _ := h.user(client, "admin@example.com")
	h.makeAdmin(tid, admin)
	ada, _, _ := h.user(client, "ada@example.com")
	env.Clock.Advance(time.Second)
	bob, _, _ := h.user(client, "bob@example.com")
	h.expect(h.do("POST", base+"/permissions", access, M{"name": "docs:read"}), 201, "")
	reader := h.expect(h.do("POST", base+"/roles", access, M{"name": "reader", "permissions": []string{"docs:read"}}), 201, "").get(t, "id")
	auditor := h.expect(h.do("POST", base+"/roles", access, M{"name": "auditor"}), 201, "").get(t, "id")

	empty := func(path string) {
		t.Helper()
		if r := h.expect(h.do("GET", path, access, nil), 200, ""); string(r.Body.Data) != "[]" {
			t.Fatalf("GET %s: want an empty list: %s", path, r.Raw)
		}
	}
	empty(base + "/groups")

	// Create, read, change.
	made := h.expect(h.do("POST", base+"/groups", access, M{"name": "support", "description": "First line"}), 201, "")
	id, tag := made.get(t, "id"), etag(t, made)
	g := base + "/groups/" + id
	members := map[string]bool{}
	for k := range data[map[string]any](t, made) {
		members[k] = true
	}
	if len(members) != 6 || made.get(t, "tenant_id") != tid || made.get(t, "name") != "support" || made.get(t, "description") != "First line" ||
		!members["created_at"] || !members["updated_at"] {
		t.Fatalf("created group: %s", made.Raw)
	}
	h.expect(h.do("POST", base+"/groups", access, M{"name": "support"}), 409, "name_taken")
	h.expect(h.do("POST", base+"/groups", access, M{"name": "no spaces"}), 400, "validation_failed")
	h.expect(h.do("POST", base+"/groups", access, M{"name": "x", "roles": []string{reader}}), 400, "invalid_json")
	if r := h.expect(h.do("POST", base+"/groups", access, M{"name": "x"}, "Idempotency-Key", "k1"), 400, "validation_failed"); field(r, "idempotency_key") == "" {
		t.Fatalf("the refusal does not name the header: %s", r.Raw)
	}
	if got := h.expect(h.do("GET", g, access, nil), 200, ""); etag(t, got) != tag || string(got.Body.Data) != string(made.Body.Data) {
		t.Fatalf("a read gives another group than the create:\n%s\n%s", got.Raw, made.Raw)
	}
	if r := h.do("GET", g, access, nil, "If-None-Match", tag); r.Status != http.StatusNotModified || r.Raw != "" || r.Header.Get("ETag") != tag {
		t.Fatalf("If-None-Match with the tag: %d %q", r.Status, r.Raw)
	}
	upd := h.expect(h.do("PATCH", g, access, M{"description": "Second line"}, "If-Match", tag), 200, "")
	if upd.get(t, "name") != "support" || upd.get(t, "description") != "Second line" || etag(t, upd) == tag {
		t.Fatalf("updated group: %s", upd.Raw)
	}
	h.expect(h.do("PATCH", g, access, M{"name": "late"}, "If-Match", tag), 412, "precondition_failed")
	h.expect(h.do("GET", g, access, nil, "If-None-Match", tag), 200, "")
	tag = etag(t, upd)

	// Roles, sorted by name, with their permissions.
	empty(g + "/roles")
	for _, role := range []string{reader, auditor, reader} { // the last one again: idempotent
		h.expect(h.do("PUT", g+"/roles/"+role, access, nil), 204, "")
	}
	roles := data[[]named](t, h.expect(h.do("GET", g+"/roles", access, nil), 200, ""))
	if len(roles) != 2 || roles[0].ID != auditor || roles[1].ID != reader || !slices.Equal(roles[1].Permissions, []string{"docs:read"}) {
		t.Fatalf("group roles: %+v", roles)
	}

	// Members, as users, newest first, in pages.
	empty(g + "/members")
	for _, u := range []string{bob, ada, bob} {
		h.expect(h.do("PUT", g+"/members/"+u, access, nil), 204, "")
	}
	page := h.expect(h.do("GET", g+"/members?limit=1", access, nil), 200, "")
	first, p := data[[]named](t, page), page.Body.Meta.Pagination
	if len(first) != 1 || first[0].ID != bob || first[0].Email != "bob@example.com" || p == nil || p.Limit != 1 || p.Total != 2 || p.NextCursor == "" {
		t.Fatalf("first page of members: %s", page.Raw)
	}
	page = h.expect(h.do("GET", g+"/members?limit=1&cursor="+p.NextCursor, access, nil), 200, "")
	if second := data[[]named](t, page); len(second) != 1 || second[0].ID != ada || page.Body.Meta.Pagination.NextCursor != "" {
		t.Fatalf("second page of members: %s", page.Raw)
	}
	h.expect(h.do("GET", g+"/members?limit=0", access, nil), 400, "validation_failed")

	// Neither roles nor members are part of the group's tag.
	if got := h.expect(h.do("GET", g, access, nil), 200, ""); etag(t, got) != tag {
		t.Fatal("assigning roles and members changed the group's tag")
	}

	// A second group: the paged list, a member cursor of another group, and the
	// groups of a user, sorted by name.
	env.Clock.Advance(time.Second)
	other := h.expect(h.do("POST", base+"/groups", access, M{"name": "billing"}), 201, "").get(t, "id")
	list := h.expect(h.do("GET", base+"/groups?limit=1", access, nil), 200, "")
	if got, q := data[[]named](t, list), list.Body.Meta.Pagination; len(got) != 1 || got[0].ID != other || q == nil || q.Total != 2 || q.NextCursor == "" {
		t.Fatalf("groups, first page: %s", list.Raw)
	}
	list = h.expect(h.do("GET", base+"/groups?limit=1&cursor="+list.Body.Meta.Pagination.NextCursor, access, nil), 200, "")
	if got := data[[]named](t, list); len(got) != 1 || got[0].ID != id {
		t.Fatalf("groups, second page: %s", list.Raw)
	}
	h.expect(h.do("GET", base+"/groups/"+other+"/members?cursor="+p.NextCursor, access, nil), 400, "validation_failed")
	h.expect(h.do("PATCH", base+"/groups/"+other, access, M{"name": "support"}), 409, "name_taken")
	h.expect(h.do("PUT", base+"/groups/"+other+"/members/"+ada, access, nil), 204, "")
	in := h.expect(h.do("GET", base+"/users/"+ada+"/groups", access, nil), 200, "")
	if got := data[[]named](t, in); len(got) != 2 || got[0].Name != "billing" || got[1].Name != "support" || in.Body.Meta.Pagination != nil {
		t.Fatalf("ada's groups: %s", in.Raw)
	}
	empty(base + "/users/" + admin + "/groups")
	h.expect(h.do("GET", base+"/users/unknown/groups", access, nil), 404, "not_found")

	// The roles listed for a user stay the direct ones.
	empty(base + "/users/" + ada + "/roles")

	// The three limits.
	st.full = true
	h.expect(h.do("POST", base+"/groups", access, M{"name": "one-more"}), 409, "group_limit_reached")
	h.expect(h.do("PUT", g+"/roles/"+reader, access, nil), 409, "group_role_limit_reached")
	h.expect(h.do("PUT", g+"/members/"+ada, access, nil), 409, "user_group_limit_reached")
	st.full = false

	// Take it all apart.
	for _, path := range []string{g + "/roles/" + auditor, g + "/members/" + bob} {
		h.expect(h.do("DELETE", path, access, nil), 204, "")
		h.expect(h.do("DELETE", path, access, nil), 404, "not_found")
	}
	if got := data[[]named](t, h.expect(h.do("GET", g+"/roles", access, nil), 200, "")); len(got) != 1 || got[0].ID != reader {
		t.Fatalf("roles after a removal: %+v", got)
	}
	if got := data[[]named](t, h.expect(h.do("GET", g+"/members", access, nil), 200, "")); len(got) != 1 || got[0].ID != ada {
		t.Fatalf("members after a removal: %+v", got)
	}
	h.expect(h.do("DELETE", g, access, nil), 204, "")
	for _, c := range [][2]string{
		{"GET", g}, {"DELETE", g}, {"GET", g + "/roles"}, {"GET", g + "/members"},
		{"PUT", g + "/roles/" + reader}, {"PUT", g + "/members/" + ada},
	} {
		h.expect(h.do(c[0], c[1], access, nil), 404, "not_found")
	}
	h.expect(h.do("PATCH", g, access, M{"name": "x"}), 404, "not_found")
	if got := data[[]named](t, h.expect(h.do("GET", base+"/users/"+ada+"/groups", access, nil), 200, "")); len(got) != 1 || got[0].ID != other {
		t.Fatalf("ada's groups after the delete: %+v", got)
	}
}

// TestEffectivePermissionsNameTheGroups: an answer says for each role whether
// it is assigned directly, and through which groups, always as a list.
func TestEffectivePermissionsNameTheGroups(t *testing.T) {
	h := newHarness(t, nil)
	m := machineClient(t, h, "acme")
	uid, _, _ := h.user(m.basic, "ada@example.com")
	other := h.expect(h.do("POST", m.base+"/roles", adminKey, M{"name": "zeta", "permissions": []string{"ledger:read"}}), 201, "").get(t, "id")
	group := h.expect(h.do("POST", m.base+"/groups", adminKey, M{"name": "finance"}), 201, "").get(t, "id")
	for _, path := range []string{
		m.app + "/roles/" + m.roleID,
		m.base + "/users/" + uid + "/roles/" + other,
		m.base + "/groups/" + group + "/roles/" + m.roleID,
		m.base + "/groups/" + group + "/roles/" + other,
		m.base + "/groups/" + group + "/members/" + uid,
	} {
		h.expect(h.do("PUT", path, adminKey, nil), 204, "")
	}
	ref := func(id, name, direct, groups string) string {
		return `{"id":"` + id + `","name":"` + name + `","direct":` + direct + `,"groups":[` + groups + `]}`
	}
	finance := `{"id":"` + group + `","name":"finance"}`
	want := `[{"permission":"ledger:read","reserved":false,"roles":[` + ref(m.roleID, "ledger-writer", "false", finance) + `,` + ref(other, "zeta", "true", finance) + `]},` +
		`{"permission":"ledger:write","reserved":false,"roles":[` + ref(m.roleID, "ledger-writer", "false", finance) + `]}]`
	if got := string(h.expect(h.do("GET", m.base+"/users/"+uid+"/effective-permissions", adminKey, nil), 200, "").Body.Data); got != want {
		t.Errorf("of the user:\ngot  %s\nwant %s", got, want)
	}
	role := ref(m.roleID, "ledger-writer", "true", "")
	want = `[{"permission":"ledger:read","reserved":false,"roles":[` + role + `]},{"permission":"ledger:write","reserved":false,"roles":[` + role + `]}]`
	if got := string(h.expect(h.do("GET", m.app+"/effective-permissions", adminKey, nil), 200, "").Body.Data); got != want {
		t.Errorf("of the application:\ngot  %s\nwant %s", got, want)
	}
}
