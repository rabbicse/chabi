package service_test

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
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
	return app.Application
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
	by := []domain.RoleRef{{ID: r.ID, Name: "ledger-writer", Direct: true, Groups: []domain.GroupRef{}}}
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
	want := []domain.EffectivePermission{{Permission: "ledger:read", Roles: []domain.RoleRef{{ID: r.ID, Name: "ledger-reader", Direct: true, Groups: []domain.GroupRef{}}}}}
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
	if len(events) != 1 || !reflect.DeepEqual(events[0].Metadata, map[string]string{"scope": all, "scope_count": "3"}) {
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
	t.Run("introspection_of_a_token_that_claims_them", func(t *testing.T) {
		c, _ := w.grant("")
		c.Permissions = []string{domain.PermissionAdmin, "Keyora:Admin", "ledger:read"}
		c.Scope = strings.Join(c.Permissions, " ")
		signed, err := w.Svc.Keys().Signer(jwt.DefaultAlgorithm).Sign(*c)
		must(t, err)
		in := w.introspect(w.app, signed)
		if !in.Active || !reflect.DeepEqual(in.Permissions, []string{"ledger:read"}) || in.Scope != "ledger:read" {
			t.Fatalf("answer = %+v", in)
		}
	})
}

func (w *world) introspect(asker *domain.Application, token string) *service.Introspection {
	w.t.Helper()
	in, err := w.Svc.Introspect(ctx, asker, token)
	must(w.t, err)
	return in
}

func TestMachineIntrospectionIsTheIntersection(t *testing.T) {
	w := newWorld(t, nil)
	tid, aid := w.tenant.ID, w.app.ID
	writer, reporter := w.machineRoles()
	name := "resource-server"
	asker, _, err := w.Svc.CreateApplication(ctx, tid, service.ApplicationInput{Name: &name}, meta)
	must(t, err)
	tok, _, err := w.Svc.ClientCredentialsGrant(ctx, w.app, "", meta)
	must(t, err)
	full := tok.AccessToken
	tok, _, err = w.Svc.ClientCredentialsGrant(ctx, w.app, "ledger:read", meta)
	must(t, err)
	narrowed := tok.AccessToken

	want := func(t *testing.T, token string, roles, perms []string) {
		t.Helper()
		in := w.introspect(asker.Application, token)
		if !in.Active || !reflect.DeepEqual(in.Roles, roles) || !reflect.DeepEqual(in.Permissions, perms) || in.Scope != strings.Join(perms, " ") {
			t.Fatalf("active %v, roles %v, permissions %v, scope %q; want roles %v, permissions %v",
				in.Active, in.Roles, in.Permissions, in.Scope, roles, perms)
		}
	}

	t.Run("full_token", func(t *testing.T) {
		want(t, full, []string{"ledger-writer", "reporter"}, []string{"ledger:read", "ledger:write", "report:read"})
	})
	t.Run("narrowed_token", func(t *testing.T) {
		want(t, narrowed, nil, []string{"ledger:read"})
	})
	t.Run("after_unassign", func(t *testing.T) {
		must(t, w.Svc.UnassignApplicationRole(ctx, tid, aid, reporter.ID, meta))
		want(t, full, []string{"ledger-writer"}, []string{"ledger:read", "ledger:write"})
	})
	t.Run("permission_added_later_is_not_reported", func(t *testing.T) {
		_, err := w.Svc.CreatePermission(ctx, tid, "ledger:close", "", meta)
		must(t, err)
		_, err = w.Svc.SetRolePermissions(ctx, tid, writer.ID, []string{"ledger:read", "ledger:write", "ledger:close"}, meta)
		must(t, err)
		want(t, full, []string{"ledger-writer"}, []string{"ledger:read", "ledger:write"})
	})
	t.Run("another_tenant_asking", func(t *testing.T) {
		_, foreign, _ := w.newTenant("globex")
		if in := w.introspect(foreign, full); !reflect.DeepEqual(*in, service.Introspection{}) {
			t.Fatalf("answer = %+v", in)
		}
	})
	t.Run("no_roles_left", func(t *testing.T) {
		must(t, w.Svc.UnassignApplicationRole(ctx, tid, aid, writer.ID, meta))
		for _, token := range []string{full, narrowed} {
			want(t, token, nil, nil)
			raw, err := json.Marshal(w.introspect(asker.Application, token))
			must(t, err)
			var m map[string]any
			must(t, json.Unmarshal(raw, &m))
			for _, member := range []string{"roles", "permissions", "scope"} {
				if _, ok := m[member]; ok {
					t.Fatalf("the answer has %q: %s", member, raw)
				}
			}
		}
	})
}

// The application asking may have been identified from a cached copy of its
// tenant, so introspection reads the tenant's status from the store itself.
func TestMachineTokenOfASuspendedTenantIsInactive(t *testing.T) {
	w := newWorld(t, nil)
	tok, _, err := w.Svc.ClientCredentialsGrant(ctx, w.app, "", meta)
	must(t, err)
	if !w.introspect(w.app, tok.AccessToken).Active {
		t.Fatal("the token is not active to begin with")
	}
	status := domain.StatusSuspended
	_, err = w.Svc.UpdateTenant(ctx, w.tenant.ID, service.TenantInput{Status: &status}, meta)
	must(t, err)
	if in := w.introspect(w.app, tok.AccessToken); !reflect.DeepEqual(*in, service.Introspection{}) {
		t.Fatalf("answer = %+v", in)
	}
}

func TestUserIntrospectionHasNoScope(t *testing.T) {
	w := newWorld(t, nil)
	u := w.register("ada@example.com")
	must(t, w.Svc.AssignRole(ctx, w.tenant.ID, u.ID, w.role(w.tenant.ID, "ledger-writer", "ledger:write").ID, meta))
	in := w.introspect(w.app, w.login("ada@example.com").AccessToken)
	if !in.Active || len(in.Permissions) != 1 || in.Scope != "" {
		t.Fatalf("answer = %+v", in)
	}
	raw, err := json.Marshal(in)
	must(t, err)
	if strings.Contains(string(raw), `"scope"`) {
		t.Fatalf("answer = %s", raw)
	}
}

// The event of a grant holds the granted names only as far as they fit, and
// says how many there were. The token is not cut.
func TestClientCredentialsAuditScopeIsCapped(t *testing.T) {
	w := newWorld(t, nil)
	tid := w.tenant.ID
	// 42 names of 100 bytes: 40 of them and their spaces fit in 4 KiB. Many
	// more would make a token above jwt.MaxTokenBytes.
	names := make([]string, 42)
	for i := range names {
		names[i] = fmt.Sprintf("p%02d:%s", i, strings.Repeat("x", 96))
	}
	must(t, w.Svc.AssignApplicationRole(ctx, tid, w.app.ID, w.role(tid, "wide", names...).ID, meta))

	c, granted := w.grant("")
	all := strings.Join(names, " ")
	if granted != all || c.Scope != all || !slices.Equal(c.Permissions, names) {
		t.Fatalf("granted %d bytes, claim %d bytes, %d permissions", len(granted), len(c.Scope), len(c.Permissions))
	}
	events := w.auditEvents(tid, "token.client_credentials")
	if len(events) != 1 {
		t.Fatalf("%d events", len(events))
	}
	md := events[0].Metadata
	if md["scope"] != strings.Join(names[:40], " ") || md["scope_count"] != "42" {
		t.Fatalf("scope of %d bytes, count %q", len(md["scope"]), md["scope_count"])
	}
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
