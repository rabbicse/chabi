package service_test

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/jwt"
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

// grant issues a client-credentials token for w.app and returns its verified
// claims and the granted scope.
func (w *world) grant(scope string) (*jwt.Claims, string) {
	w.t.Helper()
	tok, granted, err := w.Svc.ClientCredentialsGrant(ctx, w.app, scope, meta)
	must(w.t, err)
	return w.claims(tok.AccessToken), granted
}

// wirePayload is the token's claim set as it is on the wire.
func wirePayload(t *testing.T, token string) map[string]any {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[1])
	must(t, err)
	var m map[string]any
	must(t, json.Unmarshal(raw, &m))
	return m
}

func members(m map[string]any) []string {
	names := []string{}
	for n := range m {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// machineRoles gives w.app the roles ledger-writer and reporter. A user and a
// second application of the tenant hold other roles.
func (w *world) machineRoles() (writer, reporter *domain.Role) {
	w.t.Helper()
	tid := w.tenant.ID
	writer = w.role(tid, "ledger-writer", "ledger:read", "ledger:write")
	reporter = w.role(tid, "reporter", "report:read", "ledger:read")
	for _, r := range []*domain.Role{reporter, writer} {
		must(w.t, w.Svc.AssignApplicationRole(ctx, tid, w.app.ID, r.ID, meta))
	}
	u := w.register("ada@example.com")
	must(w.t, w.Svc.AssignRole(ctx, tid, u.ID, w.role(tid, "user-admin", "users:delete").ID, meta))
	name := "other"
	other, _, err := w.Svc.CreateApplication(ctx, tid, service.ApplicationInput{Name: &name}, meta)
	must(w.t, err)
	must(w.t, w.Svc.AssignApplicationRole(ctx, tid, other.ID, w.role(tid, "other-role", "other:thing").ID, meta))
	return writer, reporter
}

func TestMachineTokenWithoutRolesCarriesNothing(t *testing.T) {
	w := newWorld(t, nil)
	// Roles exist in the tenant, but none is the application's.
	w.role(w.tenant.ID, "ledger-writer", "ledger:write")
	want := []string{"aud", "client_id", "exp", "iat", "iss", "jti", "nbf", "sub", "tid", "token_use"}

	tok, granted, err := w.Svc.ClientCredentialsGrant(ctx, w.app, "", meta)
	must(t, err)
	if granted != "" {
		t.Fatalf("granted = %q", granted)
	}
	if got := members(wirePayload(t, tok.AccessToken)); !reflect.DeepEqual(got, want) {
		t.Fatalf("claims = %v, want %v", got, want)
	}
	old, err := w.Svc.ClientCredentials(ctx, w.app, meta)
	must(t, err)
	if got := members(wirePayload(t, old.AccessToken)); !reflect.DeepEqual(got, want) {
		t.Fatalf("ClientCredentials claims = %v, want %v", got, want)
	}
	events := w.auditEvents(w.tenant.ID, "token.client_credentials")
	if len(events) != 2 {
		t.Fatalf("%d events", len(events))
	}
	for _, e := range events {
		if len(e.Metadata) != 0 {
			t.Fatalf("metadata = %v", e.Metadata)
		}
	}
}

func TestMachineTokenCarriesAssignedPermissions(t *testing.T) {
	w := newWorld(t, nil)
	tid, aid := w.tenant.ID, w.app.ID
	writer, reporter := w.machineRoles()
	const all = "ledger:read ledger:write report:read"

	c, granted := w.grant("")
	if !reflect.DeepEqual(c.Roles, []string{"ledger-writer", "reporter"}) {
		t.Fatalf("roles = %v", c.Roles)
	}
	if !reflect.DeepEqual(c.Permissions, []string{"ledger:read", "ledger:write", "report:read"}) {
		t.Fatalf("permissions = %v", c.Permissions)
	}
	if c.Scope != all || granted != all {
		t.Fatalf("scope claim = %q, returned = %q", c.Scope, granted)
	}
	events := w.auditEvents(tid, "token.client_credentials")
	if len(events) != 1 || !reflect.DeepEqual(events[0].Metadata, map[string]string{"scope": all}) {
		t.Fatalf("events = %+v", events)
	}

	t.Run("unassigned_role_is_gone_from_the_next_token", func(t *testing.T) {
		must(t, w.Svc.UnassignApplicationRole(ctx, tid, aid, reporter.ID, meta))
		c, _ := w.grant("")
		if !reflect.DeepEqual(c.Roles, []string{"ledger-writer"}) || !reflect.DeepEqual(c.Permissions, []string{"ledger:read", "ledger:write"}) {
			t.Fatalf("roles = %v, permissions = %v", c.Roles, c.Permissions)
		}
	})
	t.Run("role_change_reaches_the_next_token", func(t *testing.T) {
		_, err := w.Svc.SetRolePermissions(ctx, tid, writer.ID, []string{"ledger:read"}, meta)
		must(t, err)
		c, _ := w.grant("")
		if !reflect.DeepEqual(c.Permissions, []string{"ledger:read"}) || c.Scope != "ledger:read" {
			t.Fatalf("permissions = %v, scope = %q", c.Permissions, c.Scope)
		}
	})
}

func TestScopeCanOnlyNarrow(t *testing.T) {
	w := newWorld(t, nil)
	w.machineRoles()
	// A stored name the service would never create. It is held, so only the
	// check of the requested name's form refuses it.
	tid := w.tenant.ID
	odd := w.role(tid, "odd", "ledger:read")
	must(t, w.Store.CreatePermission(ctx, &domain.Permission{ID: security.NewID(), TenantID: tid, Name: "bad!", CreatedAt: w.Clock.Now()}))
	_, err := w.Svc.SetRolePermissions(ctx, tid, odd.ID, []string{"bad!"}, meta)
	must(t, err)
	must(t, w.Svc.AssignApplicationRole(ctx, tid, w.app.ID, odd.ID, meta))

	for scope, want := range map[string]string{
		"ledger:read":                          "ledger:read",
		"report:read  ledger:read ledger:read": "ledger:read report:read",
		"   ":                                  "bad! ledger:read ledger:write report:read",
	} {
		c, granted := w.grant(scope)
		if granted != want || c.Scope != want || !reflect.DeepEqual(c.Permissions, strings.Fields(want)) {
			t.Fatalf("scope %q: granted %q, claim %q, permissions %v", scope, granted, c.Scope, c.Permissions)
		}
	}

	// Every name of the long one is held, so only its length refuses it.
	long := "ledger:read" + strings.Repeat(" ", 4097-2*len("ledger:read")) + "ledger:read"
	if len(long) != 4097 {
		t.Fatalf("long scope is %d bytes", len(long))
	}
	before := w.events("token.client_credentials")
	message := ""
	for _, scope := range []string{"users:delete", "other:thing", "nope:nothing", "chabi:admin", "ledger:read users:delete",
		"ledger:read\tbad name!", "bad!", "openid", long} {
		tok, granted, err := w.Svc.ClientCredentialsGrant(ctx, w.app, scope, meta)
		if !errors.Is(err, domain.ErrInvalidScope) || tok != nil || granted != "" {
			t.Fatalf("scope %.40q: token %v, granted %q, error %v", scope, tok != nil, granted, err)
		}
		if message == "" {
			message = err.Error()
		}
		if err.Error() != message {
			t.Fatalf("scope %.40q: message %q, want %q", scope, err.Error(), message)
		}
	}
	if after := w.events("token.client_credentials"); after != before {
		t.Fatalf("%d events for refused scopes", after-before)
	}
}

func TestNarrowedTokenCarriesNoRoles(t *testing.T) {
	w := newWorld(t, nil)
	w.machineRoles()
	for _, scope := range []string{"ledger:read", "ledger:read ledger:write report:read"} {
		tok, _, err := w.Svc.ClientCredentialsGrant(ctx, w.app, scope, meta)
		must(t, err)
		if c := w.claims(tok.AccessToken); len(c.Roles) != 0 {
			t.Fatalf("scope %q: roles = %v", scope, c.Roles)
		}
		if _, ok := wirePayload(t, tok.AccessToken)["roles"]; ok {
			t.Fatalf("scope %q: the payload has a roles member", scope)
		}
	}
}

func TestMachineTokenNeverCarriesReservedPermissions(t *testing.T) {
	w := newWorld(t, nil)
	tid := w.tenant.ID
	ops := w.role(tid, "ops", "ledger:read")
	must(t, w.Svc.AssignApplicationRole(ctx, tid, w.app.ID, ops.ID, meta))

	t.Run("added_to_the_role_afterwards", func(t *testing.T) {
		must(t, w.Store.CreatePermission(ctx, &domain.Permission{ID: security.NewID(), TenantID: tid, Name: "Keyora:Admin", CreatedAt: w.Clock.Now()}))
		_, err := w.Svc.SetRolePermissions(ctx, tid, ops.ID, []string{"ledger:read", domain.PermissionAdmin, "Keyora:Admin"}, meta)
		must(t, err)
		c, granted := w.grant("")
		if !reflect.DeepEqual(c.Permissions, []string{"ledger:read"}) || c.Scope != "ledger:read" || granted != "ledger:read" {
			t.Fatalf("permissions = %v, scope = %q, granted = %q", c.Permissions, c.Scope, granted)
		}
		for _, scope := range []string{domain.PermissionAdmin, "Keyora:Admin", "ledger:read " + domain.PermissionAdmin} {
			_, _, err := w.Svc.ClientCredentialsGrant(ctx, w.app, scope, meta)
			wantErr(t, err, domain.ErrInvalidScope)
		}
	})
}

func TestMachineTokenCannotCallChabi(t *testing.T) {
	w := newWorld(t, nil)
	w.machineRoles()
	for _, scope := range []string{"", "ledger:read"} {
		tok, _, err := w.Svc.ClientCredentialsGrant(ctx, w.app, scope, meta)
		must(t, err)
		if c := w.claims(tok.AccessToken); len(c.Permissions) == 0 {
			t.Fatal("the token carries no authority")
		}
		_, err = w.Svc.Authenticate(ctx, tok.AccessToken)
		wantErr(t, err, domain.ErrInvalidToken)
	}
}

func TestMachineTokenAudienceIsItsOwnClient(t *testing.T) {
	w := newWorld(t, nil)
	w.machineRoles()
	c, _ := w.grant("")
	if !reflect.DeepEqual(c.Audience, jwt.Audience{w.app.ClientID}) || c.Subject != w.app.ClientID || c.SessionID != "" || !c.IsMachine() {
		t.Fatalf("claims = %+v", c)
	}
	w.register("grace@example.com")
	if user := w.claims(w.login("grace@example.com").AccessToken); user.IsMachine() {
		t.Fatalf("a user token is a machine token: %+v", user)
	}
}

func TestDeletedRoleLeavesNoAuthority(t *testing.T) {
	w := newWorld(t, nil)
	tid := w.tenant.ID
	r := w.role(tid, "ledger-writer", "ledger:read", "ledger:write")
	must(t, w.Svc.AssignApplicationRole(ctx, tid, w.app.ID, r.ID, meta))
	if c, _ := w.grant(""); len(c.Permissions) != 2 {
		t.Fatalf("permissions = %v", c.Permissions)
	}
	must(t, w.Svc.DeleteRole(ctx, tid, r.ID, meta))
	w.role(tid, "ledger-writer", "ledger:read", "ledger:write")

	c, granted := w.grant("")
	if len(c.Roles) != 0 || len(c.Permissions) != 0 || c.Scope != "" || granted != "" {
		t.Fatalf("roles = %v, permissions = %v, scope = %q", c.Roles, c.Permissions, c.Scope)
	}
}
