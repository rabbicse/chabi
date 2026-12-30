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

// wantEvent checks the metadata of the only event of the type on the target.
func (w *world) wantEvent(typ, targetID string, want map[string]string) {
	w.t.Helper()
	var got []map[string]string
	for _, e := range w.auditEvents(w.tenant.ID, typ) {
		if e.TargetID == targetID {
			got = append(got, e.Metadata)
		}
	}
	if len(got) != 1 || !reflect.DeepEqual(got[0], want) {
		w.t.Errorf("%s: %v, want one with %v", typ, got, want)
	}
}

// marked is md with the mark of an administrator grant if admin is set.
func marked(md map[string]string, admin bool) map[string]string {
	if admin {
		md["grants_admin"] = "true"
	}
	return md
}

func TestRoleCreatedRecordsAdminGrants(t *testing.T) {
	w := newWorld(t, nil)
	w.role(w.tenant.ID, "first", "doc:read", "doc:write")
	for name, c := range map[string]struct {
		perms []string
		admin bool
	}{
		"boss":  {[]string{"doc:read", domain.PermissionAdmin}, true},
		"plain": {[]string{"doc:read"}, false},
		"empty": {nil, false},
		// The name gives nothing.
		"administrator": {[]string{"doc:write"}, false},
	} {
		r := w.role(w.tenant.ID, name, c.perms...)
		w.wantEvent("role.created", r.ID, marked(map[string]string{"name": name}, c.admin))
	}
}

func TestRolePermissionsSetRecordsAdminGrants(t *testing.T) {
	w := newWorld(t, nil)
	r := w.role(w.tenant.ID, "writer", "doc:write")
	set := func(what string, names []string, admin bool) map[string]string {
		t.Helper()
		md := w.permissionsSet(r.ID, names)
		if v, ok := md["grants_admin"]; ok != admin || admin && v != "true" {
			t.Errorf("%s: grants_admin %q (present: %v), want present: %v", what, v, ok, admin)
		}
		return md
	}
	set("plain", []string{"doc:write"}, false)
	set("granted", []string{"doc:write", domain.PermissionAdmin}, true)
	set("kept", []string{domain.PermissionAdmin}, true)
	set("taken away", []string{"doc:write"}, false)
	set("none", nil, false)

	// The list of names is cut before chabi:admin; the mark is not.
	var names []string
	for i := range 60 {
		names = append(names, fmt.Sprintf("p%02d:%s", i, strings.Repeat("x", 96)))
	}
	w.role(w.tenant.ID, "long", names...)
	md := set("last of many", append(names, domain.PermissionAdmin), true)
	if strings.Contains(md["permissions"], domain.PermissionAdmin) || md["permission_count"] != "61" {
		t.Errorf("the names are not cut before chabi:admin: count %q", md["permission_count"])
	}
}

func TestRoleAssignmentsRecordAdminGrants(t *testing.T) {
	w := newWorld(t, nil)
	tid := w.tenant.ID
	for name, c := range map[string]struct {
		perm  string
		admin bool
	}{"boss": {domain.PermissionAdmin, true}, "plain": {"doc:write", false}} {
		r, u := w.role(tid, name, "doc:read", c.perm), w.register(name+"@example.com")
		must(t, w.Svc.AssignRole(ctx, tid, u.ID, r.ID, meta))
		w.wantEvent("user.role.assigned", u.ID, marked(map[string]string{"role_id": r.ID}, c.admin))

		app, _, err := w.Svc.CreateApplication(ctx, tid, service.ApplicationInput{Name: &name}, meta)
		must(t, err)
		must(t, w.Svc.AssignApplicationRole(ctx, tid, app.ID, r.ID, meta))
		w.wantEvent("application.role.assigned", app.ID, marked(map[string]string{"role_id": r.ID}, c.admin))
	}
}

// failReadStore fails the one read it names.
type failReadStore struct {
	store.Store
	fail string
}

var errRead = errors.New("database is down")

func (s *failReadStore) check(read string) error {
	if s.fail == read {
		return errRead
	}
	return nil
}

func (s *failReadStore) GetRole(c context.Context, tenantID, id string) (*domain.Role, error) {
	if err := s.check("GetRole"); err != nil {
		return nil, err
	}
	return s.Store.GetRole(c, tenantID, id)
}

func (s *failReadStore) GetGroup(c context.Context, tenantID, id string) (*domain.Group, error) {
	if err := s.check("GetGroup"); err != nil {
		return nil, err
	}
	return s.Store.GetGroup(c, tenantID, id)
}

func (s *failReadStore) ListGroupRoles(c context.Context, tenantID, groupID string) ([]*domain.Role, error) {
	if err := s.check("ListGroupRoles"); err != nil {
		return nil, err
	}
	return s.Store.ListGroupRoles(c, tenantID, groupID)
}

func (s *failReadStore) ListGroupMembers(c context.Context, tenantID, groupID string, p store.Page) ([]*domain.User, int, error) {
	if err := s.check("ListGroupMembers"); err != nil {
		return nil, 0, err
	}
	return s.Store.ListGroupMembers(c, tenantID, groupID, p)
}

// A change that cannot be recorded in full is not made: each read that the
// audit event needs fails on its own, and nothing is written.
func TestAuditReadFailureRefusesTheChange(t *testing.T) {
	for _, c := range []struct {
		name, read, event string
		call              func(w *world, g *domain.Group, u *domain.User, r *domain.Role) error
	}{
		{"AssignGroupRole", "GetRole", "group.role.assigned", func(w *world, g *domain.Group, _ *domain.User, r *domain.Role) error {
			return w.Svc.AssignGroupRole(ctx, g.TenantID, g.ID, r.ID, meta)
		}},
		{"AssignGroupRole", "ListGroupMembers", "group.role.assigned", func(w *world, g *domain.Group, _ *domain.User, r *domain.Role) error {
			return w.Svc.AssignGroupRole(ctx, g.TenantID, g.ID, r.ID, meta)
		}},
		{"AddGroupMember", "ListGroupRoles", "group.member.added", func(w *world, g *domain.Group, u *domain.User, _ *domain.Role) error {
			return w.Svc.AddGroupMember(ctx, g.TenantID, g.ID, u.ID, meta)
		}},
		{"DeleteGroup", "GetGroup", "group.deleted", func(w *world, g *domain.Group, _ *domain.User, _ *domain.Role) error {
			return w.Svc.DeleteGroup(ctx, g.TenantID, g.ID, meta)
		}},
		{"AssignRole", "GetRole", "user.role.assigned", func(w *world, _ *domain.Group, u *domain.User, r *domain.Role) error {
			return w.Svc.AssignRole(ctx, u.TenantID, u.ID, r.ID, meta)
		}},
		{"AssignApplicationRole", "GetRole", "application.role.assigned", func(w *world, _ *domain.Group, _ *domain.User, r *domain.Role) error {
			return w.Svc.AssignApplicationRole(ctx, r.TenantID, w.app.ID, r.ID, meta)
		}},
	} {
		t.Run(c.name+"/"+c.read, func(t *testing.T) {
			inner := memory.New()
			st := &failReadStore{Store: inner}
			w := &world{Env: testutil.NewEnv(t, st, nil), t: t}
			w.tenant, w.app, w.secret = w.newTenant("acme")
			tid := w.tenant.ID
			g, u, r := w.group(tid, "staff"), w.register("ada@example.com"), w.role(tid, "boss", domain.PermissionAdmin)

			st.fail = c.read
			if err := c.call(w, g, u, r); !errors.Is(err, errRead) {
				t.Errorf("got %v, want the read's error", err)
			}
			if _, err := inner.GetGroup(ctx, tid, g.ID); err != nil {
				t.Errorf("the group: %v", err)
			}
			groupRoles, err := inner.ListGroupRoles(ctx, tid, g.ID)
			must(t, err)
			_, members, err := inner.ListGroupMembers(ctx, tid, g.ID, store.Page{Limit: 1})
			must(t, err)
			userRoles, err := inner.ListUserRoles(ctx, tid, u.ID)
			must(t, err)
			appRoles, err := inner.ListApplicationRoles(ctx, tid, w.app.ID)
			must(t, err)
			if len(groupRoles)+members+len(userRoles)+len(appRoles) != 0 {
				t.Errorf("written: %d group roles, %d members, %d user roles, %d application roles",
					len(groupRoles), members, len(userRoles), len(appRoles))
			}
			if n := w.events(c.event); n != 0 {
				t.Errorf("%d events %s", n, c.event)
			}
			// The same call works when the read does.
			st.fail = ""
			must(t, c.call(w, g, u, r))
			if n := w.events(c.event); n != 1 {
				t.Errorf("%d events %s after the retry, want 1", n, c.event)
			}
		})
	}
}
