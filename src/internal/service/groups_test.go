package service_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

func (w *world) group(tenantID, name string) *domain.Group {
	w.t.Helper()
	g, err := w.Svc.CreateGroup(ctx, tenantID, name, "", meta)
	must(w.t, err)
	return g
}

// members registers n users named after the group and puts them in it.
func (w *world) members(g *domain.Group, n int) []*domain.User {
	w.t.Helper()
	var out []*domain.User
	for i := range n {
		u := w.register(fmt.Sprintf("%s-%d@example.com", g.Name, i))
		must(w.t, w.Svc.AddGroupMember(ctx, g.TenantID, g.ID, u.ID, meta))
		out = append(out, u)
	}
	return out
}

func (w *world) memberIDs(g *domain.Group) []string {
	w.t.Helper()
	list, info, err := w.Svc.ListGroupMembers(ctx, g.TenantID, g.ID, service.PageRequest{})
	must(w.t, err)
	if info.Total != len(list) {
		w.t.Fatalf("total %d of %d members", info.Total, len(list))
	}
	ids := []string{}
	for _, u := range list {
		ids = append(ids, u.ID)
	}
	return ids
}

// groupEvents returns the tenant's group.* events by type.
func (w *world) groupEvents(tenantID string) map[string][]*domain.AuditEvent {
	w.t.Helper()
	out := map[string][]*domain.AuditEvent{}
	for _, e := range w.trail(tenantID) {
		if strings.HasPrefix(e.Type, "group.") {
			out[e.Type] = append(out[e.Type], e)
		}
	}
	return out
}

func TestGroupCRUD(t *testing.T) {
	w := newWorld(t, nil)
	tid := w.tenant.ID
	other, _, _ := w.newTenant("globex")

	g, err := w.Svc.CreateGroup(ctx, tid, "staff", " Everyone ", meta)
	must(t, err)
	if g.ID == "" || g.TenantID != tid || g.Name != "staff" || g.Description != "Everyone" || !g.CreatedAt.Equal(w.Clock.Now()) || !g.UpdatedAt.Equal(g.CreatedAt) {
		t.Fatalf("created %+v", g)
	}
	got, err := w.Svc.GetGroup(ctx, tid, g.ID)
	must(t, err)
	if service.ETag(got) != service.ETag(g) {
		t.Fatalf("read %+v, created %+v", got, g)
	}

	_, err = w.Svc.CreateGroup(ctx, tid, "a b", "", meta)
	wantField(t, err, "name")
	_, err = w.Svc.CreateGroup(ctx, tid, "long", strings.Repeat("x", 501), meta)
	wantField(t, err, "description")
	_, err = w.Svc.CreateGroup(ctx, tid, "staff", "", meta)
	wantCode(t, err, domain.KindConflict, "name_taken")
	elsewhere, err := w.Svc.CreateGroup(ctx, other.ID, "staff", "", meta)
	must(t, err)

	ops := w.group(tid, "ops")
	_, err = w.Svc.UpdateGroup(ctx, tid, ops.ID, ptr("staff"), nil, meta)
	wantCode(t, err, domain.KindConflict, "name_taken")
	_, err = w.Svc.UpdateGroup(ctx, tid, ops.ID, ptr("a b"), nil, meta)
	wantField(t, err, "name")
	_, err = w.Svc.UpdateGroup(ctx, tid, ops.ID, nil, ptr(strings.Repeat("x", 501)), meta)
	wantField(t, err, "description")
	if got, err = w.Svc.GetGroup(ctx, tid, ops.ID); err != nil || service.ETag(got) != service.ETag(ops) {
		t.Fatalf("a refused update changed the group: %+v, %v", got, err)
	}
	updated, err := w.Svc.UpdateGroup(ctx, tid, ops.ID, ptr("operations"), nil, meta)
	must(t, err)
	if updated.Name != "operations" || updated.Description != "" || !updated.UpdatedAt.After(ops.UpdatedAt) {
		t.Fatalf("updated %+v", updated)
	}
	updated, err = w.Svc.UpdateGroup(ctx, tid, ops.ID, ptr("operations"), ptr("on call"), meta)
	must(t, err)
	if updated.Name != "operations" || updated.Description != "on call" {
		t.Fatalf("updated %+v", updated)
	}

	list, info, err := w.Svc.ListGroups(ctx, tid, service.PageRequest{Limit: 1})
	must(t, err)
	if len(list) != 1 || info.Total != 2 || info.NextCursor == "" {
		t.Fatalf("first page: %d groups, %+v", len(list), info)
	}
	rest, info, err := w.Svc.ListGroups(ctx, tid, service.PageRequest{Limit: 1, Cursor: info.NextCursor})
	must(t, err)
	if len(rest) != 1 || rest[0].ID == list[0].ID || info.NextCursor != "" {
		t.Fatalf("second page: %+v, %+v", rest, info)
	}

	for name, err := range map[string]error{
		"get":    func() error { _, err := w.Svc.GetGroup(ctx, tid, elsewhere.ID); return err }(),
		"update": func() error { _, err := w.Svc.UpdateGroup(ctx, tid, elsewhere.ID, ptr("x"), nil, meta); return err }(),
		"delete": w.Svc.DeleteGroup(ctx, tid, elsewhere.ID, meta),
	} {
		if !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("%s in another tenant: %v", name, err)
		}
	}
	must(t, w.Svc.DeleteGroup(ctx, tid, g.ID, meta))
	_, err = w.Svc.GetGroup(ctx, tid, g.ID)
	wantErr(t, err, domain.ErrNotFound)

	// The store's limit is not mistaken for a taken name.
	for i := 1; i < domain.MaxGroupsPerTenant; i++ {
		must(t, w.Store.CreateGroup(ctx, &domain.Group{ID: fmt.Sprint("g", i), TenantID: tid, Name: fmt.Sprint("g", i)}))
	}
	_, err = w.Svc.CreateGroup(ctx, tid, "one-more", "", meta)
	wantErr(t, err, domain.ErrGroupLimitReached)
}

func TestGroupIfMatch(t *testing.T) {
	w := newWorld(t, nil)
	tid := w.tenant.ID
	g := w.group(tid, "staff")
	first := service.ETag(g)
	r := w.role(tid, "writer", "doc:write")
	must(t, w.Svc.AssignGroupRole(ctx, tid, g.ID, r.ID, meta))
	w.members(g, 1)
	got, err := w.Svc.GetGroup(ctx, tid, g.ID)
	must(t, err)
	if service.ETag(got) != first {
		t.Fatal("a role or a member changed the tag")
	}

	updated, err := w.Svc.UpdateGroup(ctx, tid, g.ID, ptr("crew"), nil, ifMatch(first))
	must(t, err)
	_, err = w.Svc.UpdateGroup(ctx, tid, g.ID, ptr("stale"), nil, ifMatch(first))
	wantPrecondition(t, err)
	got, err = w.Svc.GetGroup(ctx, tid, g.ID)
	must(t, err)
	if got.Name != "crew" || service.ETag(got) != service.ETag(updated) {
		t.Fatalf("a refused update wrote %+v", got)
	}
}

func TestGroupListsNeedTheirParent(t *testing.T) {
	w := newWorld(t, nil)
	tid := w.tenant.ID
	other, _, _ := w.newTenant("globex")
	g, u := w.group(tid, "staff"), w.register("ada@example.com")
	for _, c := range []struct{ name, tenantID, groupID, userID string }{
		{"unknown", tid, "nope", "nope"},
		{"other tenant", other.ID, g.ID, u.ID},
	} {
		_, err := w.Svc.ListGroupRoles(ctx, c.tenantID, c.groupID)
		if !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("%s: roles: %v", c.name, err)
		}
		_, _, err = w.Svc.ListGroupMembers(ctx, c.tenantID, c.groupID, service.PageRequest{Limit: 10})
		if !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("%s: members: %v", c.name, err)
		}
		_, err = w.Svc.ListUserGroups(ctx, c.tenantID, c.userID)
		if !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("%s: a user's groups: %v", c.name, err)
		}
	}

	r := w.role(tid, "writer", "doc:write")
	must(t, w.Svc.AssignGroupRole(ctx, tid, g.ID, r.ID, meta))
	must(t, w.Svc.AddGroupMember(ctx, tid, g.ID, u.ID, meta))
	roles, err := w.Svc.ListGroupRoles(ctx, tid, g.ID)
	must(t, err)
	if len(roles) != 1 || roles[0].ID != r.ID || !reflect.DeepEqual(roles[0].Permissions, []string{"doc:write"}) {
		t.Fatalf("roles = %+v", roles)
	}
	groups, err := w.Svc.ListUserGroups(ctx, tid, u.ID)
	must(t, err)
	if len(groups) != 1 || groups[0].ID != g.ID {
		t.Fatalf("groups = %+v", groups)
	}
	if ids := w.memberIDs(g); !reflect.DeepEqual(ids, []string{u.ID}) {
		t.Fatalf("members = %v", ids)
	}
}

func TestGroupMemberCursorIsBoundToItsGroup(t *testing.T) {
	w := newWorld(t, nil)
	tid := w.tenant.ID
	other, _, _ := w.newTenant("globex")
	a, b := w.group(tid, "a"), w.group(tid, "b")
	for _, u := range w.members(a, 3) {
		must(t, w.Svc.AddGroupMember(ctx, tid, b.ID, u.ID, meta))
	}
	page, info, err := w.Svc.ListGroupMembers(ctx, tid, a.ID, service.PageRequest{Limit: 2})
	must(t, err)
	if len(page) != 2 || info.Total != 3 || info.NextCursor == "" {
		t.Fatalf("%d members, %+v", len(page), info)
	}
	next := service.PageRequest{Limit: 2, Cursor: info.NextCursor}
	rest, _, err := w.Svc.ListGroupMembers(ctx, tid, a.ID, next)
	must(t, err)
	if len(rest) != 1 || rest[0].ID == page[0].ID || rest[0].ID == page[1].ID {
		t.Fatalf("second page %+v", rest)
	}
	_, _, err = w.Svc.ListGroupMembers(ctx, tid, b.ID, next)
	wantField(t, err, "cursor")
	_, _, err = w.Svc.ListUsers(ctx, tid, store.UserFilter{}, next)
	wantField(t, err, "cursor")

	_, info, err = w.Svc.ListGroups(ctx, tid, service.PageRequest{Limit: 1})
	must(t, err)
	_, _, err = w.Svc.ListGroups(ctx, other.ID, service.PageRequest{Limit: 1, Cursor: info.NextCursor})
	wantField(t, err, "cursor")
}

func TestGroupAuditEvents(t *testing.T) {
	w := newWorld(t, nil)
	tid := w.tenant.ID
	r, u := w.role(tid, "writer", "doc:write"), w.register("ada@example.com")
	taken := w.group(tid, "taken")
	before := w.groupEvents(tid)
	if len(before["group.created"]) != 1 {
		t.Fatalf("events = %v", before)
	}

	for name, fail := range map[string]func() error{
		"create":   func() error { _, err := w.Svc.CreateGroup(ctx, tid, "taken", "", meta); return err },
		"update":   func() error { _, err := w.Svc.UpdateGroup(ctx, tid, taken.ID, ptr("a b"), nil, meta); return err },
		"delete":   func() error { return w.Svc.DeleteGroup(ctx, tid, "nope", meta) },
		"assign":   func() error { return w.Svc.AssignGroupRole(ctx, tid, "nope", r.ID, meta) },
		"unassign": func() error { return w.Svc.UnassignGroupRole(ctx, tid, taken.ID, r.ID, meta) },
		"add":      func() error { return w.Svc.AddGroupMember(ctx, tid, "nope", u.ID, meta) },
		"remove":   func() error { return w.Svc.RemoveGroupMember(ctx, tid, taken.ID, u.ID, meta) },
	} {
		if fail() == nil {
			t.Errorf("%s succeeded", name)
		}
	}
	if after := w.groupEvents(tid); !reflect.DeepEqual(after, before) {
		t.Errorf("failed operations left events: %v", after)
	}

	g := w.group(tid, "staff")
	_, err := w.Svc.UpdateGroup(ctx, tid, g.ID, ptr("crew"), nil, meta)
	must(t, err)
	must(t, w.Svc.AssignGroupRole(ctx, tid, g.ID, r.ID, meta))
	must(t, w.Svc.AddGroupMember(ctx, tid, g.ID, u.ID, meta))
	must(t, w.Svc.RemoveGroupMember(ctx, tid, g.ID, u.ID, meta))
	must(t, w.Svc.UnassignGroupRole(ctx, tid, g.ID, r.ID, meta))
	must(t, w.Svc.DeleteGroup(ctx, tid, g.ID, meta))

	got := map[string][]map[string]string{}
	for typ, events := range w.groupEvents(tid) {
		for _, e := range events {
			if e.TargetID == g.ID {
				got[typ] = append(got[typ], e.Metadata)
			} else if e.TargetID != taken.ID {
				t.Errorf("%s has target %q", typ, e.TargetID)
			}
		}
	}
	want := map[string][]map[string]string{
		"group.created":         {{"name": "staff"}},
		"group.updated":         {{"name": "crew"}},
		"group.role.assigned":   {{"role_id": r.ID, "member_count": "0"}},
		"group.member.added":    {{"user_id": u.ID}},
		"group.member.removed":  {{"user_id": u.ID}},
		"group.role.unassigned": {{"role_id": r.ID}},
		"group.deleted":         {{"name": "crew"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("events\n got %v\nwant %v", got, want)
	}
}

// chabi:admin decides, not the role's name: any role can hold it.
func TestGroupAuditRecordsAdminGrants(t *testing.T) {
	w := newWorld(t, nil)
	tid := w.tenant.ID
	for _, c := range []struct {
		group, perm string
		grants      bool
	}{{"boss", domain.PermissionAdmin, true}, {"plain", "doc:write", false}} {
		t.Run(c.group, func(t *testing.T) {
			g := w.group(tid, c.group)
			w.members(g, 3)
			r := w.role(tid, "role-of-"+c.group, c.perm)
			must(t, w.Svc.AssignGroupRole(ctx, tid, g.ID, r.ID, meta))
			u := w.register(c.group + "-late@example.com")
			must(t, w.Svc.AddGroupMember(ctx, tid, g.ID, u.ID, meta))

			assigned := map[string]string{"role_id": r.ID, "member_count": "3"}
			added := map[string]string{"user_id": u.ID}
			if c.grants {
				assigned["grants_admin"], added["grants_admin"] = "true", "true"
			}
			seen := 0
			for _, e := range w.auditEvents(tid, "group.role.assigned") {
				if e.TargetID == g.ID {
					seen++
					if !reflect.DeepEqual(e.Metadata, assigned) {
						t.Errorf("group.role.assigned: %v, want %v", e.Metadata, assigned)
					}
				}
			}
			for _, e := range w.auditEvents(tid, "group.member.added") {
				if e.Metadata["user_id"] == u.ID {
					seen++
					if !reflect.DeepEqual(e.Metadata, added) {
						t.Errorf("group.member.added: %v, want %v", e.Metadata, added)
					}
				}
			}
			if seen != 2 {
				t.Errorf("%d events, want 2", seen)
			}
		})
	}
}

// groupReadStore fails the reads that the metadata of a grant needs.
type groupReadStore struct {
	store.Store
	err error
}

func (s *groupReadStore) ListGroupRoles(c context.Context, tenantID, groupID string) ([]*domain.Role, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.Store.ListGroupRoles(c, tenantID, groupID)
}

func (s *groupReadStore) ListGroupMembers(c context.Context, tenantID, groupID string, p store.Page) ([]*domain.User, int, error) {
	if s.err != nil {
		return nil, 0, s.err
	}
	return s.Store.ListGroupMembers(c, tenantID, groupID, p)
}

// A grant that cannot be recorded in full is not made.
func TestGroupAuditReadFailureRefusesTheGrant(t *testing.T) {
	st := &groupReadStore{Store: memory.New()}
	w := &world{Env: testutil.NewEnv(t, st, nil), t: t}
	w.tenant, w.app, w.secret = w.newTenant("acme")
	tid := w.tenant.ID
	g, u, r := w.group(tid, "staff"), w.register("ada@example.com"), w.role(tid, "writer", "doc:write")

	st.err = errors.New("database is down")
	addErr := w.Svc.AddGroupMember(ctx, tid, g.ID, u.ID, meta)
	assignErr := w.Svc.AssignGroupRole(ctx, tid, g.ID, r.ID, meta)
	down := st.err
	st.err = nil
	if !errors.Is(addErr, down) || !errors.Is(assignErr, down) {
		t.Errorf("AddGroupMember: %v, AssignGroupRole: %v, want the read's error", addErr, assignErr)
	}
	if ids := w.memberIDs(g); len(ids) != 0 {
		t.Errorf("members = %v", ids)
	}
	roles, err := w.Svc.ListGroupRoles(ctx, tid, g.ID)
	must(t, err)
	if len(roles) != 0 {
		t.Errorf("%d roles", len(roles))
	}
}
