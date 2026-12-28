package grpcapi_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

func TestTenantManagement(t *testing.T) {
	h := newHarness(t, nil)
	tid, c := h.tenant("acme")

	_, err := h.tenants.CreateTenant(h.root(), &chabipb.CreateTenantRequest{Slug: "acme", Name: "Again"})
	expect(t, err, codes.AlreadyExists, "slug_taken")
	_, err = h.tenants.CreateTenant(h.root(), &chabipb.CreateTenantRequest{Slug: "Not A Slug", Name: "x"})
	if md := expect(t, err, codes.InvalidArgument, "validation_failed"); md["slug"] == "" {
		t.Fatalf("validation error does not name the field: %v", md)
	}
	_, err = h.tenants.CreateTenant(h.root(), &chabipb.CreateTenantRequest{Slug: "nameless"})
	expect(t, err, codes.InvalidArgument, "validation_failed")

	got := must(h.tenants.GetTenant(h.root(), &chabipb.GetTenantRequest{TenantId: tid}))(t).GetTenant()
	if got.GetSlug() != "acme" || got.GetStatus() != "active" || got.GetCreatedAt() == nil {
		t.Fatalf("tenant: %v", got)
	}
	_, err = h.tenants.GetTenant(h.root(), &chabipb.GetTenantRequest{TenantId: "unknown"})
	expect(t, err, codes.NotFound, "not_found")

	h.tenant("beta")
	if list := must(h.tenants.ListTenants(h.root(), &chabipb.ListTenantsRequest{}))(t); list.GetTotal() != 2 || len(list.GetTenants()) != 2 {
		t.Fatalf("tenants: %v", list)
	}
	if list := must(h.tenants.ListTenants(h.root(), &chabipb.ListTenantsRequest{Limit: 1, Offset: 1}))(t); list.GetTotal() != 2 || len(list.GetTenants()) != 1 {
		t.Fatalf("paging: %v", list)
	}
	for _, bad := range []*chabipb.ListTenantsRequest{{Limit: -1}, {Limit: 101}, {Offset: -1}} {
		_, err = h.tenants.ListTenants(h.root(), bad)
		expect(t, err, codes.InvalidArgument, "validation_failed")
	}

	// Only the fields that are set change.
	name := "Acme Corp"
	if upd := must(h.tenants.UpdateTenant(h.root(), &chabipb.UpdateTenantRequest{TenantId: tid, Name: &name}))(t).GetTenant(); upd.GetName() != name || upd.GetStatus() != "active" {
		t.Fatalf("renamed tenant: %v", upd)
	}
	bogus := "bogus"
	_, err = h.tenants.UpdateTenant(h.root(), &chabipb.UpdateTenantRequest{TenantId: tid, Status: &bogus})
	expect(t, err, codes.InvalidArgument, "validation_failed")

	// Suspending a tenant stops its applications at once.
	must(h.auth.Register(h.basic(c), &chabipb.RegisterRequest{Email: "bob@example.com", Password: password}))(t)
	suspended := "suspended"
	if upd := must(h.tenants.UpdateTenant(h.root(), &chabipb.UpdateTenantRequest{TenantId: tid, Status: &suspended}))(t).GetTenant(); upd.GetName() != name || upd.GetStatus() != suspended {
		t.Fatalf("suspended tenant: %v", upd)
	}
	_, err = h.auth.Login(h.basic(c), &chabipb.LoginRequest{Email: "bob@example.com", Password: password})
	expect(t, err, codes.Unauthenticated, "invalid_client")
}

func TestApplicationManagement(t *testing.T) {
	h := newHarness(t, nil)
	tid, _ := h.tenant("acme")

	ttl := int64(300)
	created := must(h.apps.CreateApplication(h.root(), &chabipb.CreateApplicationRequest{
		TenantId: tid, Name: "api", RedirectUris: []string{"https://api.test/cb"},
		AccessTokenTtlSeconds: &ttl,
	}))(t)
	app, oldSecret := created.GetApplication(), created.GetClientSecret()
	if app.GetType() != "confidential" || !strings.HasPrefix(app.GetClientId(), "app_") || !strings.HasPrefix(oldSecret, "chs_") ||
		app.GetAccessTokenTtlSeconds() != 300 || app.GetRefreshTokenTtlSeconds() <= 300 ||
		strings.Join(app.GetRedirectUris(), ",") != "https://api.test/cb" || app.GetStatus() != "active" {
		t.Fatalf("created application: %v", created)
	}

	// Neither the secret nor its stored hash can be read back.
	stored, err := h.env.Store.GetApplication(t.Context(), tid, app.GetId())
	if err != nil || stored.ClientSecretHash == "" {
		t.Fatalf("stored application: %v %v", stored, err)
	}
	leaks := func(m proto.Message) bool {
		text := prototext.Format(m)
		return strings.Contains(text, oldSecret) || strings.Contains(text, stored.ClientSecretHash) || strings.Contains(text, "secret")
	}
	got := must(h.apps.GetApplication(h.root(), &chabipb.GetApplicationRequest{TenantId: tid, Id: app.GetId()}))(t)
	if !proto.Equal(got.GetApplication(), app) || leaks(got) {
		t.Fatalf("read application: %v", got)
	}
	list := must(h.apps.ListApplications(h.root(), &chabipb.ListApplicationsRequest{TenantId: tid, Limit: 1, Offset: 1}))(t)
	if list.GetTotal() != 2 || len(list.GetApplications()) != 1 || leaks(list) {
		t.Fatalf("listed applications: %v", list)
	}

	_, err = h.apps.CreateApplication(h.root(), &chabipb.CreateApplicationRequest{TenantId: tid, Name: "api"})
	expect(t, err, codes.AlreadyExists, "name_taken")
	_, err = h.apps.CreateApplication(h.root(), &chabipb.CreateApplicationRequest{TenantId: tid})
	expect(t, err, codes.InvalidArgument, "validation_failed")
	_, err = h.apps.CreateApplication(h.root(), &chabipb.CreateApplicationRequest{TenantId: tid, Name: "x", Type: "hybrid"})
	expect(t, err, codes.InvalidArgument, "validation_failed")
	_, err = h.apps.CreateApplication(h.root(), &chabipb.CreateApplicationRequest{TenantId: tid, Name: "x", RedirectUris: []string{"https://x.test/*"}})
	if md := expect(t, err, codes.InvalidArgument, "validation_failed"); md["redirect_uris"] == "" {
		t.Fatalf("validation error does not name the field: %v", md)
	}

	// A partial update changes only what is set, and a list that is set
	// replaces the stored one, also with nothing.
	name := "API"
	upd := must(h.apps.UpdateApplication(h.root(), &chabipb.UpdateApplicationRequest{TenantId: tid, Id: app.GetId(), Name: &name,
		AllowedOrigins: &chabipb.StringList{Values: []string{"https://api.test"}}}))(t)
	if a := upd.GetApplication(); a.GetName() != "API" || strings.Join(a.GetAllowedOrigins(), ",") != "https://api.test" ||
		strings.Join(a.GetRedirectUris(), ",") != "https://api.test/cb" ||
		a.GetAccessTokenTtlSeconds() != 300 || leaks(upd) {
		t.Fatalf("updated application: %v", upd)
	}
	upd = must(h.apps.UpdateApplication(h.root(), &chabipb.UpdateApplicationRequest{TenantId: tid, Id: app.GetId(),
		RedirectUris: &chabipb.StringList{}}))(t)
	if a := upd.GetApplication(); len(a.GetRedirectUris()) != 0 || a.GetName() != "API" || len(a.GetAllowedOrigins()) != 1 {
		t.Fatalf("cleared fields: %v", upd)
	}
	tooShort := int64(5)
	_, err = h.apps.UpdateApplication(h.root(), &chabipb.UpdateApplicationRequest{TenantId: tid, Id: app.GetId(), AccessTokenTtlSeconds: &tooShort})
	expect(t, err, codes.InvalidArgument, "validation_failed")

	// Rotation returns a new secret and retires the old one at once.
	rot := must(h.apps.RotateApplicationSecret(h.root(), &chabipb.RotateApplicationSecretRequest{TenantId: tid, Id: app.GetId()}))(t)
	if rot.GetClientSecret() == "" || rot.GetClientSecret() == oldSecret || rot.GetApplication().GetId() != app.GetId() {
		t.Fatalf("rotated secret: %v", rot)
	}
	login := &chabipb.LoginRequest{Email: "a@b.co", Password: password}
	_, err = h.auth.Login(h.basic(client{app.GetClientId(), oldSecret}), login)
	expect(t, err, codes.Unauthenticated, "invalid_client")
	_, err = h.auth.Login(h.basic(client{app.GetClientId(), rot.GetClientSecret()}), login)
	expect(t, err, codes.Unauthenticated, "invalid_credentials")

	spa := must(h.apps.CreateApplication(h.root(), &chabipb.CreateApplicationRequest{TenantId: tid, Name: "spa", Type: "public"}))(t)
	_, err = h.apps.RotateApplicationSecret(h.root(), &chabipb.RotateApplicationSecretRequest{TenantId: tid, Id: spa.GetApplication().GetId()})
	expect(t, err, codes.InvalidArgument, "not_confidential")

	must(h.apps.DeleteApplication(h.root(), &chabipb.DeleteApplicationRequest{TenantId: tid, Id: app.GetId()}))(t)
	_, err = h.apps.DeleteApplication(h.root(), &chabipb.DeleteApplicationRequest{TenantId: tid, Id: app.GetId()})
	expect(t, err, codes.NotFound, "not_found")
	_, err = h.apps.GetApplication(h.root(), &chabipb.GetApplicationRequest{TenantId: tid, Id: app.GetId()})
	expect(t, err, codes.NotFound, "not_found")
}

func TestUserRoleAndSessionManagement(t *testing.T) {
	h := newHarness(t, nil)
	tid, c := h.tenant("acme")

	created := must(h.users.CreateUser(h.root(), &chabipb.CreateUserRequest{TenantId: tid, Email: "Bob@Example.com", Password: password, Name: "Bob", EmailVerified: true}))(t)
	uid := created.GetUser().GetId()
	if u := created.GetUser(); u.GetEmail() != "bob@example.com" || !u.GetEmailVerified() || u.GetName() != "Bob" {
		t.Fatalf("created user: %v", u)
	}
	stored, err := h.env.Store.GetUser(t.Context(), tid, uid)
	if err != nil || stored.PasswordHash == "" {
		t.Fatalf("stored user: %v %v", stored, err)
	}
	leaks := func(m proto.Message) bool {
		text := prototext.Format(m)
		return strings.Contains(text, stored.PasswordHash) || strings.Contains(text, password) || strings.Contains(text, "hash")
	}
	if leaks(created) {
		t.Fatalf("created user leaks credential material: %v", created)
	}
	_, err = h.users.CreateUser(h.root(), &chabipb.CreateUserRequest{TenantId: tid, Email: "bob@example.com", Password: password})
	expect(t, err, codes.AlreadyExists, "email_taken")
	_, err = h.users.CreateUser(h.root(), &chabipb.CreateUserRequest{TenantId: tid, Email: "nope", Password: password})
	if md := expect(t, err, codes.InvalidArgument, "validation_failed"); md["email"] == "" {
		t.Fatalf("validation error does not name the field: %v", md)
	}

	if got := must(h.users.GetUser(h.root(), &chabipb.GetUserRequest{TenantId: tid, Id: uid}))(t); !proto.Equal(got.GetUser(), created.GetUser()) || leaks(got) {
		t.Fatalf("read user: %v", got)
	}
	name := "Robert"
	if upd := must(h.users.UpdateUser(h.root(), &chabipb.UpdateUserRequest{TenantId: tid, Id: uid, Name: &name}))(t); upd.GetUser().GetName() != name ||
		!upd.GetUser().GetEmailVerified() || upd.GetUser().GetStatus() != "active" || leaks(upd) {
		t.Fatalf("renamed user: %v", upd)
	}
	unverified := false
	if upd := must(h.users.UpdateUser(h.root(), &chabipb.UpdateUserRequest{TenantId: tid, Id: uid, EmailVerified: &unverified}))(t); upd.GetUser().GetEmailVerified() ||
		upd.GetUser().GetName() != name {
		t.Fatalf("an optional field set to false was not applied: %v", upd)
	}

	// Disabling a user ends their sessions.
	login := must(h.auth.Login(h.basic(c), &chabipb.LoginRequest{Email: "bob@example.com", Password: password}))(t)
	if list := must(h.sessions.ListSessions(h.root(), &chabipb.ListSessionsRequest{TenantId: tid, UserId: uid, ActiveOnly: true}))(t); list.GetTotal() != 1 ||
		list.GetSessions()[0].GetId() != login.GetTokens().GetSessionId() || list.GetSessions()[0].GetUserId() != uid {
		t.Fatalf("sessions: %v", list)
	}
	disabled := "disabled"
	must(h.users.UpdateUser(h.root(), &chabipb.UpdateUserRequest{TenantId: tid, Id: uid, Status: &disabled}))(t)
	_, err = h.account.GetMe(h.bearer(login.GetTokens().GetAccessToken()), &chabipb.GetMeRequest{})
	expect(t, err, codes.Unauthenticated, "invalid_token")
	if list := must(h.users.ListUsers(h.root(), &chabipb.ListUsersRequest{TenantId: tid, Status: "disabled", Email: "BOB"}))(t); list.GetTotal() != 1 ||
		list.GetUsers()[0].GetId() != uid || leaks(list) {
		t.Fatalf("filtering: %v", list)
	}
	if list := must(h.users.ListUsers(h.root(), &chabipb.ListUsersRequest{TenantId: tid, Status: "active"}))(t); list.GetTotal() != 0 {
		t.Fatalf("filtering: %v", list)
	}
	if list := must(h.sessions.ListSessions(h.root(), &chabipb.ListSessionsRequest{TenantId: tid, UserId: uid, ActiveOnly: true}))(t); list.GetTotal() != 0 {
		t.Fatalf("disabled user still has active sessions: %v", list)
	}
	if list := must(h.sessions.ListSessions(h.root(), &chabipb.ListSessionsRequest{TenantId: tid}))(t); list.GetTotal() != 1 || list.GetSessions()[0].GetRevokedAt() == nil {
		t.Fatalf("the revoked session should still be listed: %v", list)
	}

	// An administrator ends a session by ID.
	active := "active"
	must(h.users.UpdateUser(h.root(), &chabipb.UpdateUserRequest{TenantId: tid, Id: uid, Status: &active}))(t)
	login = must(h.auth.Login(h.basic(c), &chabipb.LoginRequest{Email: "bob@example.com", Password: password}))(t)
	must(h.sessions.RevokeSession(h.root(), &chabipb.RevokeSessionRequest{TenantId: tid, Id: login.GetTokens().GetSessionId()}))(t)
	must(h.sessions.RevokeSession(h.root(), &chabipb.RevokeSessionRequest{TenantId: tid, Id: login.GetTokens().GetSessionId()}))(t) // idempotent
	_, err = h.account.GetMe(h.bearer(login.GetTokens().GetAccessToken()), &chabipb.GetMeRequest{})
	expect(t, err, codes.Unauthenticated, "invalid_token")
	_, err = h.sessions.RevokeSession(h.root(), &chabipb.RevokeSessionRequest{TenantId: tid, Id: "unknown"})
	expect(t, err, codes.NotFound, "not_found")

	// Permissions and roles.
	perm := must(h.roles.CreatePermission(h.root(), &chabipb.CreatePermissionRequest{TenantId: tid, Name: "orders:read", Description: "Read orders"}))(t).GetPermission()
	if perm.GetId() == "" || perm.GetName() != "orders:read" || perm.GetDescription() != "Read orders" || perm.GetTenantId() != tid {
		t.Fatalf("permission: %v", perm)
	}
	for reason, req := range map[string]*chabipb.CreatePermissionRequest{
		"name_taken":        {TenantId: tid, Name: "orders:read"},
		"validation_failed": {TenantId: tid, Name: "has spaces"},
	} {
		_, err = h.roles.CreatePermission(h.root(), req)
		if info := errorInfo(err); info.GetReason() != reason {
			t.Fatalf("got %v, want reason %s", err, reason)
		}
	}
	// The reserved prefix cannot be used, and control characters are refused.
	_, err = h.roles.CreatePermission(h.root(), &chabipb.CreatePermissionRequest{TenantId: tid, Name: "chabi:super"})
	expect(t, err, codes.InvalidArgument, "validation_failed")
	_, err = h.roles.CreatePermission(h.root(), &chabipb.CreatePermissionRequest{TenantId: tid, Name: "ok:name", Description: "bad\x00byte"})
	expect(t, err, codes.InvalidArgument, "validation_failed")
	if list := must(h.roles.ListPermissions(h.root(), &chabipb.ListPermissionsRequest{TenantId: tid}))(t); list.GetTotal() != 2 {
		t.Fatalf("permissions (orders:read and the built-in chabi:admin): %v", list)
	}

	role := must(h.roles.CreateRole(h.root(), &chabipb.CreateRoleRequest{TenantId: tid, Name: "viewer"}))(t).GetRole()
	rid := role.GetId()
	_, err = h.roles.CreateRole(h.root(), &chabipb.CreateRoleRequest{TenantId: tid, Name: "viewer"})
	expect(t, err, codes.AlreadyExists, "name_taken")
	_, err = h.roles.SetRolePermissions(h.root(), &chabipb.SetRolePermissionsRequest{TenantId: tid, Id: rid, Permissions: []string{"nope"}})
	expect(t, err, codes.InvalidArgument, "validation_failed")
	if set := must(h.roles.SetRolePermissions(h.root(), &chabipb.SetRolePermissionsRequest{TenantId: tid, Id: rid, Permissions: []string{"orders:read"}}))(t); strings.Join(set.GetRole().GetPermissions(), ",") != "orders:read" {
		t.Fatalf("role: %v", set)
	}
	newName, desc := "reader", "Read only"
	if upd := must(h.roles.UpdateRole(h.root(), &chabipb.UpdateRoleRequest{TenantId: tid, Id: rid, Name: &newName, Description: &desc}))(t).GetRole(); upd.GetName() != "reader" || upd.GetDescription() != "Read only" {
		t.Fatalf("updated role: %v", upd)
	}
	if got := must(h.roles.GetRole(h.root(), &chabipb.GetRoleRequest{TenantId: tid, Id: rid}))(t).GetRole(); got.GetName() != "reader" || len(got.GetPermissions()) != 1 {
		t.Fatalf("read role: %v", got)
	}
	if list := must(h.roles.ListRoles(h.root(), &chabipb.ListRolesRequest{TenantId: tid}))(t); list.GetTotal() != 2 {
		t.Fatalf("roles (reader and the built-in chabi-admin): %v", list)
	}

	// The built-in role and permission are protected.
	adminRole := h.adminRole(tid)
	_, err = h.roles.DeleteRole(h.root(), &chabipb.DeleteRoleRequest{TenantId: tid, Id: adminRole})
	expect(t, err, codes.PermissionDenied, "reserved")
	_, err = h.roles.SetRolePermissions(h.root(), &chabipb.SetRolePermissionsRequest{TenantId: tid, Id: adminRole})
	expect(t, err, codes.PermissionDenied, "reserved")

	// Role assignment.
	assign := &chabipb.AssignUserRoleRequest{TenantId: tid, UserId: uid, RoleId: rid}
	must(h.users.AssignUserRole(h.root(), assign))(t)
	must(h.users.AssignUserRole(h.root(), assign))(t) // idempotent
	_, err = h.users.AssignUserRole(h.root(), &chabipb.AssignUserRoleRequest{TenantId: tid, UserId: uid, RoleId: "unknown"})
	expect(t, err, codes.NotFound, "not_found")
	if list := must(h.users.ListUserRoles(h.root(), &chabipb.ListUserRolesRequest{TenantId: tid, UserId: uid}))(t); len(list.GetRoles()) != 1 || list.GetRoles()[0].GetName() != "reader" {
		t.Fatalf("user roles: %v", list)
	}
	if eff := must(h.users.ListEffectivePermissions(h.root(), &chabipb.ListEffectivePermissionsRequest{TenantId: tid, UserId: uid}))(t).GetPermissions(); len(eff) != 1 ||
		eff[0].GetPermission() != "orders:read" || eff[0].GetReserved() || len(eff[0].GetRoles()) != 1 || eff[0].GetRoles()[0].GetId() != rid || eff[0].GetRoles()[0].GetName() != "reader" {
		t.Fatalf("effective permissions: %v", eff)
	}
	must(h.users.UnassignUserRole(h.root(), &chabipb.UnassignUserRoleRequest{TenantId: tid, UserId: uid, RoleId: rid}))(t)
	if list := must(h.users.ListUserRoles(h.root(), &chabipb.ListUserRolesRequest{TenantId: tid, UserId: uid}))(t); len(list.GetRoles()) != 0 {
		t.Fatalf("user roles after unassigning: %v", list)
	}

	// Deleting a permission takes it off the roles that granted it.
	must(h.roles.DeletePermission(h.root(), &chabipb.DeletePermissionRequest{TenantId: tid, Id: perm.GetId()}))(t)
	if got := must(h.roles.GetRole(h.root(), &chabipb.GetRoleRequest{TenantId: tid, Id: rid}))(t).GetRole(); len(got.GetPermissions()) != 0 {
		t.Fatalf("deleted permission still on role: %v", got)
	}
	must(h.roles.DeleteRole(h.root(), &chabipb.DeleteRoleRequest{TenantId: tid, Id: rid}))(t)
	_, err = h.roles.GetRole(h.root(), &chabipb.GetRoleRequest{TenantId: tid, Id: rid})
	expect(t, err, codes.NotFound, "not_found")

	must(h.users.DeleteUser(h.root(), &chabipb.DeleteUserRequest{TenantId: tid, Id: uid}))(t)
	_, err = h.users.GetUser(h.root(), &chabipb.GetUserRequest{TenantId: tid, Id: uid})
	expect(t, err, codes.NotFound, "not_found")

	// Every change above is in the audit trail, with its actor.
	events := must(h.audit.ListAuditEvents(h.root(), &chabipb.ListAuditEventsRequest{TenantId: tid, Type: "user.deleted", ActorId: "admin-key"}))(t)
	if events.GetTotal() != 1 || events.GetEvents()[0].GetTargetId() != uid || events.GetEvents()[0].GetActorType() != "root" ||
		events.GetEvents()[0].GetRequestId() == "" || events.GetEvents()[0].GetCreatedAt() == nil {
		t.Fatalf("audit trail: %v", events)
	}
	if none := must(h.audit.ListAuditEvents(h.root(), &chabipb.ListAuditEventsRequest{TenantId: tid, Type: "user.deleted", ActorId: "someone-else"}))(t); none.GetTotal() != 0 {
		t.Fatalf("actor filter: %v", none)
	}
}

// ExportAuditEvents reads the trail of ListAuditEvents the other way round.
func TestExportAuditEvents(t *testing.T) {
	h := newHarness(t, nil)
	tid, c := h.tenant("acme")
	h.user(c, "ada@example.com")
	export := func(req *chabipb.ExportAuditEventsRequest) *chabipb.ExportAuditEventsResponse {
		t.Helper()
		req.TenantId = tid
		return must(h.audit.ExportAuditEvents(h.root(), req))(t)
	}
	ids := func(events []*chabipb.AuditEvent) []string {
		var out []string
		for _, e := range events {
			out = append(out, e.GetId())
		}
		return out
	}

	// The newest events are held back.
	if r := export(&chabipb.ExportAuditEventsRequest{}); len(r.GetEvents()) != 0 || r.GetNextCursor() != "" {
		t.Fatalf("events were not held back: %v", r)
	}
	h.env.Clock.Advance(11 * time.Second)

	list := must(h.audit.ListAuditEvents(h.root(), &chabipb.ListAuditEventsRequest{TenantId: tid, Limit: 100}))(t)
	want := ids(list.GetEvents())
	slices.Reverse(want)
	if len(want) < 3 {
		t.Fatalf("too few events to page through: %v", list)
	}
	all := export(&chabipb.ExportAuditEventsRequest{})
	if got := ids(all.GetEvents()); !slices.Equal(got, want) {
		t.Fatalf("export %v, want the list reversed %v", got, want)
	}
	end := all.GetNextCursor()

	// next_cursor continues where the page stopped.
	first := export(&chabipb.ExportAuditEventsRequest{Limit: 2})
	rest := export(&chabipb.ExportAuditEventsRequest{Cursor: proto.String(first.GetNextCursor())})
	if got := append(ids(first.GetEvents()), ids(rest.GetEvents())...); len(first.GetEvents()) != 2 || !slices.Equal(got, want) {
		t.Fatalf("paged export %v, want %v", got, want)
	}
	// With nothing new the same cursor comes back, and later finds what is new.
	if r := export(&chabipb.ExportAuditEventsRequest{Cursor: &end}); len(r.GetEvents()) != 0 || r.GetNextCursor() != end {
		t.Fatalf("export at the end: %v", r)
	}
	must(h.users.CreateUser(h.root(), &chabipb.CreateUserRequest{TenantId: tid, Email: "bob@example.com", Password: password}))(t)
	h.env.Clock.Advance(11 * time.Second)
	if r := export(&chabipb.ExportAuditEventsRequest{Cursor: &end}); len(r.GetEvents()) == 0 || r.GetNextCursor() == end {
		t.Fatalf("export of the new events: %v", r)
	}

	// The filters reach the service.
	typ, actor := all.GetEvents()[0].GetType(), all.GetEvents()[0].GetActorId()
	byType := export(&chabipb.ExportAuditEventsRequest{Type: typ})
	for _, e := range byType.GetEvents() {
		if e.GetType() != typ {
			t.Fatalf("type filter %q: %v", typ, byType)
		}
	}
	if len(byType.GetEvents()) == 0 || len(export(&chabipb.ExportAuditEventsRequest{ActorId: actor}).GetEvents()) == 0 {
		t.Fatalf("filters matched nothing: %v", byType)
	}
	at := func(year int) *timestamppb.Timestamp {
		return timestamppb.New(time.Date(year, 1, 1, 0, 0, 0, 0, time.UTC))
	}
	for _, req := range []*chabipb.ExportAuditEventsRequest{{Type: "no.such"}, {ActorId: "nobody"}, {From: at(2999)}, {To: at(2000)}} {
		if r := export(req); len(r.GetEvents()) != 0 || r.GetNextCursor() != "" {
			t.Errorf("%v: %v", req, r)
		}
	}

	// A cursor and a limit are refused as ListAuditEvents refuses them; a
	// limit of 0 is the default.
	listCursor := must(h.audit.ListAuditEvents(h.root(), &chabipb.ListAuditEventsRequest{TenantId: tid, Limit: 1}))(t).GetNextCursor()
	for name, req := range map[string]*chabipb.ExportAuditEventsRequest{
		"limit 5000":   {Limit: 5000},
		"limit 1001":   {Limit: 1001},
		"limit -1":     {Limit: -1},
		"empty cursor": {Cursor: proto.String("")},
		"list cursor":  {Cursor: &listCursor},
		"to before":    {From: at(2001), To: at(2000)},
		"invalid from": {From: &timestamppb.Timestamp{Nanos: -1}},
		"invalid to":   {To: &timestamppb.Timestamp{Seconds: 1 << 60}},
	} {
		req.TenantId = tid
		t.Run(name, func(t *testing.T) {
			_, err := h.audit.ExportAuditEvents(h.root(), req)
			expect(t, err, codes.InvalidArgument, "validation_failed")
		})
	}
	export(&chabipb.ExportAuditEventsRequest{Limit: 1000})
}

// A protobuf string must be valid UTF-8, so one stored event that is not must
// not make its page impossible to send.
func TestAuditEventsWithInvalidUTF8(t *testing.T) {
	h := newHarness(t, nil)
	tid, _ := h.tenant("acme")
	if err := h.env.Store.AppendAuditEvent(t.Context(), &domain.AuditEvent{
		ID: "bad-text", TenantID: tid, Type: "test.text", ActorType: "anonymous", UserAgent: "agent \xff",
		Metadata: map[string]string{"name": "caf\xc3"}, CreatedAt: h.env.Clock.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	h.env.Clock.Advance(time.Minute)

	check := func(name string, events []*chabipb.AuditEvent) {
		t.Helper()
		if len(events) != 1 || events[0].GetUserAgent() != "agent \uFFFD" || events[0].GetMetadata()["name"] != "caf\uFFFD" {
			t.Errorf("%s: %v", name, events)
		}
	}
	list, err := h.audit.ListAuditEvents(h.root(), &chabipb.ListAuditEventsRequest{TenantId: tid, Type: "test.text"})
	if err != nil {
		t.Errorf("list: %v", err)
	} else {
		check("list", list.GetEvents())
	}
	page, err := h.audit.ExportAuditEvents(h.root(), &chabipb.ExportAuditEventsRequest{TenantId: tid, Type: "test.text"})
	if err != nil {
		t.Errorf("export: %v", err)
	} else {
		check("export", page.GetEvents())
	}
}
