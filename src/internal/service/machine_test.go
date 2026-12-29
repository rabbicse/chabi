package service_test

import (
	"reflect"
	"testing"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
)

// role creates a role holding the permissions, and the permissions that do not
// exist yet.
func (w *world) role(tenantID, name string, perms ...string) *domain.Role {
	w.t.Helper()
	have, _, err := w.Store.ListPermissions(ctx, tenantID, store.Page{})
	must(w.t, err)
	exists := map[string]bool{}
	for _, p := range have {
		exists[p.Name] = true
	}
	for _, p := range perms {
		if !exists[p] {
			_, err := w.Svc.CreatePermission(ctx, tenantID, p, "", meta)
			must(w.t, err)
		}
	}
	r, err := w.Svc.CreateRole(ctx, tenantID, name, "", perms, meta)
	must(w.t, err)
	return r
}

func (w *world) publicApp(tenantID, name string) *domain.Application {
	w.t.Helper()
	app, _, err := w.Svc.CreateApplication(ctx, tenantID, service.ApplicationInput{
		Name: &name, Type: ptr(domain.AppPublic), RedirectURIs: ptr([]string{"https://app.test/cb"}),
	}, meta)
	must(w.t, err)
	return app
}

func (w *world) auditEvents(tenantID, typ string) []*domain.AuditEvent {
	w.t.Helper()
	list, _, err := w.Store.ListAuditEvents(ctx, tenantID, store.AuditFilter{Type: typ}, store.Page{Limit: 100})
	must(w.t, err)
	return list
}

func (w *world) appRoleNames(tenantID, applicationID string) []string {
	w.t.Helper()
	roles, err := w.Svc.ListApplicationRoles(ctx, tenantID, applicationID)
	must(w.t, err)
	names := []string{}
	for _, r := range roles {
		names = append(names, r.Name)
	}
	return names
}

func TestApplicationRoles(t *testing.T) {
	w := newWorld(t, nil)
	tid, aid := w.tenant.ID, w.app.ID
	r := w.role(tid, "ledger-writer", "ledger:write", "ledger:read")

	must(t, w.Svc.AssignApplicationRole(ctx, tid, aid, r.ID, meta))
	roles, err := w.Svc.ListApplicationRoles(ctx, tid, aid)
	must(t, err)
	if len(roles) != 1 || roles[0].ID != r.ID || len(roles[0].Permissions) != 2 {
		t.Fatalf("roles = %+v", roles)
	}
	must(t, w.Svc.AssignApplicationRole(ctx, tid, aid, r.ID, meta))

	got, err := w.Svc.ApplicationEffectivePermissions(ctx, tid, aid)
	must(t, err)
	by := []domain.RoleRef{{ID: r.ID, Name: "ledger-writer"}}
	want := []domain.EffectivePermission{{Permission: "ledger:read", Roles: by}, {Permission: "ledger:write", Roles: by}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("effective = %+v, want %+v", got, want)
	}

	must(t, w.Svc.UnassignApplicationRole(ctx, tid, aid, r.ID, meta))
	if names := w.appRoleNames(tid, aid); len(names) != 0 {
		t.Fatalf("roles after unassign = %v", names)
	}
	got, err = w.Svc.ApplicationEffectivePermissions(ctx, tid, aid)
	must(t, err)
	if got == nil || len(got) != 0 {
		t.Fatalf("effective after unassign = %#v, want empty and not nil", got)
	}
	wantErr(t, w.Svc.UnassignApplicationRole(ctx, tid, aid, r.ID, meta), domain.ErrNotFound)

	for typ, n := range map[string]int{"application.role.assigned": 2, "application.role.unassigned": 1} {
		events := w.auditEvents(tid, typ)
		if len(events) != n {
			t.Fatalf("%s: %d events, want %d", typ, len(events), n)
		}
		for _, e := range events {
			if e.TargetID != aid || !reflect.DeepEqual(e.Metadata, map[string]string{"role_id": r.ID}) {
				t.Fatalf("%s: target %q metadata %v", typ, e.TargetID, e.Metadata)
			}
		}
	}
}

func TestApplicationRolesStayInTheirTenant(t *testing.T) {
	w := newWorld(t, nil)
	a, app := w.tenant.ID, w.app.ID
	other, _, _ := w.newTenant("globex")
	b := other.ID
	roleA := w.role(a, "ledger-writer", "ledger:write")
	roleB := w.role(b, "ledger-writer", "ledger:write")

	wantErr(t, w.Svc.AssignApplicationRole(ctx, a, app, roleB.ID, meta), domain.ErrNotFound)
	wantErr(t, w.Svc.AssignApplicationRole(ctx, b, app, roleB.ID, meta), domain.ErrNotFound)

	must(t, w.Svc.AssignApplicationRole(ctx, a, app, roleA.ID, meta))
	_, err := w.Svc.ListApplicationRoles(ctx, b, app)
	wantErr(t, err, domain.ErrNotFound)
	_, err = w.Svc.ApplicationEffectivePermissions(ctx, b, app)
	wantErr(t, err, domain.ErrNotFound)
	wantErr(t, w.Svc.UnassignApplicationRole(ctx, b, app, roleA.ID, meta), domain.ErrNotFound)
	if names := w.appRoleNames(a, app); !reflect.DeepEqual(names, []string{"ledger-writer"}) {
		t.Fatalf("roles = %v", names)
	}
	for _, typ := range []string{"application.role.assigned", "application.role.unassigned"} {
		if n := len(w.auditEvents(b, typ)); n != 0 {
			t.Fatalf("%s: %d events in the other tenant", typ, n)
		}
	}
}

func TestPublicApplicationCannotHoldRoles(t *testing.T) {
	w := newWorld(t, nil)
	tid := w.tenant.ID
	app := w.publicApp(tid, "spa")
	r := w.role(tid, "ledger-writer", "ledger:write")

	wantCode(t, w.Svc.AssignApplicationRole(ctx, tid, app.ID, r.ID, meta), domain.KindInvalid, "not_confidential")
	if names := w.appRoleNames(tid, app.ID); len(names) != 0 {
		t.Fatalf("roles = %v", names)
	}
	if n := w.events("application.role.assigned"); n != 0 {
		t.Fatalf("%d events", n)
	}
}

func TestAdminRoleCannotBeAssignedToAnApplication(t *testing.T) {
	w := newWorld(t, nil)
	tid := w.tenant.ID
	roles, _, err := w.Svc.ListRoles(ctx, tid, service.PageRequest{})
	must(t, err)
	admin := ""
	for _, r := range roles {
		if r.Name == domain.RoleAdmin {
			admin = r.ID
		}
	}
	if admin == "" {
		t.Fatal("the tenant has no admin role")
	}

	wantCode(t, w.Svc.AssignApplicationRole(ctx, tid, w.app.ID, admin, meta), domain.KindForbidden, "reserved")
	if names := w.appRoleNames(tid, w.app.ID); len(names) != 0 {
		t.Fatalf("roles = %v", names)
	}
	if n := w.events("application.role.assigned"); n != 0 {
		t.Fatalf("%d events", n)
	}
}

func TestApplicationEffectivePermissionsLeaveReservedOut(t *testing.T) {
	w := newWorld(t, nil)
	tid := w.tenant.ID
	r := w.role(tid, "ledger-reader", "ledger:read")
	// The service creates no reserved names, so one that only differs in case
	// goes into the store directly.
	must(t, w.Store.CreatePermission(ctx, &domain.Permission{ID: security.NewID(), TenantID: tid, Name: "Keyora:Admin", CreatedAt: w.Clock.Now()}))
	_, err := w.Svc.SetRolePermissions(ctx, tid, r.ID, []string{"ledger:read", domain.PermissionAdmin, "Keyora:Admin"}, meta)
	must(t, err)
	must(t, w.Svc.AssignApplicationRole(ctx, tid, w.app.ID, r.ID, meta))

	got, err := w.Svc.ApplicationEffectivePermissions(ctx, tid, w.app.ID)
	must(t, err)
	want := []domain.EffectivePermission{{Permission: "ledger:read", Roles: []domain.RoleRef{{ID: r.ID, Name: "ledger-reader"}}}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("effective = %+v, want %+v", got, want)
	}
}
