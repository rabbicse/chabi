package grpcapi_test

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/ratelimit"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

// The API definition, grouped by how its callers are identified.
var (
	credentialFiles = []protoreflect.FileDescriptor{chabipb.File_chabi_v1_auth_proto, chabipb.File_chabi_v1_oauth_proto, chabipb.File_chabi_v1_sso_proto}
	accountFiles    = []protoreflect.FileDescriptor{chabipb.File_chabi_v1_account_proto}
	managementFiles = []protoreflect.FileDescriptor{
		chabipb.File_chabi_v1_tenant_proto, chabipb.File_chabi_v1_application_proto, chabipb.File_chabi_v1_user_proto,
		chabipb.File_chabi_v1_role_proto, chabipb.File_chabi_v1_session_proto, chabipb.File_chabi_v1_audit_proto,
		chabipb.File_chabi_v1_identity_provider_proto,
		chabipb.File_chabi_v1_device_proto, chabipb.File_chabi_v1_webhook_proto, chabipb.File_chabi_v1_group_proto,
		chabipb.File_chabi_v1_user_field_proto, chabipb.File_chabi_v1_invitation_proto,
	}
	allFiles = append(append(append([]protoreflect.FileDescriptor{chabipb.File_chabi_v1_types_proto},
		credentialFiles...), accountFiles...), managementFiles...)
)

// methodsOf lists every RPC defined in the given files.
func methodsOf(files []protoreflect.FileDescriptor) []protoreflect.MethodDescriptor {
	var out []protoreflect.MethodDescriptor
	for _, f := range files {
		for i := 0; i < f.Services().Len(); i++ {
			ms := f.Services().Get(i).Methods()
			for j := 0; j < ms.Len(); j++ {
				out = append(out, ms.Get(j))
			}
		}
	}
	return out
}

func fullMethod(m protoreflect.MethodDescriptor) string {
	return "/" + string(m.Parent().FullName()) + "/" + string(m.Name())
}

// invoke calls an RPC with a request that is empty apart from tenant_id,
// when the request has such a field; "" leaves it unset. It is enough to reach
// the access check
// of any RPC, which is what the tests using it are about.
func (h *harness) invoke(ctx context.Context, m protoreflect.MethodDescriptor, tenantID string) error {
	req := dynamicpb.NewMessage(m.Input())
	if fd := m.Input().Fields().ByName("tenant_id"); fd != nil && tenantID != "" {
		req.Set(fd, protoreflect.ValueOfString(tenantID))
	}
	return h.conn.Invoke(ctx, fullMethod(m), req, dynamicpb.NewMessage(m.Output()))
}

func TestPrivilegeChecks(t *testing.T) {
	// A verifier is wired and passkeys are on, so the security key and passkey
	// RPCs identify their caller (without them they answer not_found first; see
	// TestWebAuthnErrors and TestPasskeyGRPCOff). The same holds for social
	// sign-in, which needs a key (see TestSocialOffWithoutKey), and for the two
	// OPAQUE account RPCs (see TestOPAQUEGRPCOff).
	h := newHarness(t, withSocialKey(func(s *setup) { withPasskeys(true)(s); withOPAQUE(true)(s) }))
	tid, c := h.tenant("acme")
	uid, tok := h.user(c, "mallory@example.com")
	mallory := h.bearer(tok.GetAccessToken())
	adminRole := h.adminRole(tid)

	management := methodsOf(managementFiles)
	if len(management) != 81 {
		t.Fatalf("the management API has %d RPCs, want 81", len(management))
	}
	// An ordinary user is refused by every management RPC of their own
	// tenant, and so is anyone without a valid credential.
	for _, m := range management {
		t.Run(string(m.Name()), func(t *testing.T) {
			expect(t, h.invoke(mallory, m, tid), codes.PermissionDenied, "forbidden")
			expect(t, h.invoke(h.ctx(), m, tid), codes.Unauthenticated, "unauthenticated")
			expect(t, h.invoke(h.bearer("not-a-token"), m, tid), codes.Unauthenticated, "invalid_token")
			expect(t, h.invoke(h.bearer(adminKey+"x"), m, tid), codes.Unauthenticated, "invalid_token")
			// Application credentials are not a management credential.
			expect(t, h.invoke(h.basic(c), m, tid), codes.Unauthenticated, "unauthenticated")
		})
	}
	// The account RPCs need a user: the root key has no user identity.
	for _, m := range methodsOf(accountFiles) {
		t.Run(string(m.Name()), func(t *testing.T) {
			expect(t, h.invoke(h.root(), m, ""), codes.PermissionDenied, "forbidden")
			expect(t, h.invoke(h.ctx(), m, ""), codes.Unauthenticated, "unauthenticated")
			expect(t, h.invoke(h.bearer("not-a-token"), m, ""), codes.Unauthenticated, "invalid_token")
		})
	}

	// Self-promotion, with real IDs.
	_, err := h.users.AssignUserRole(mallory, &chabipb.AssignUserRoleRequest{TenantId: tid, UserId: uid, RoleId: adminRole})
	expect(t, err, codes.PermissionDenied, "forbidden")
	_, err = h.roles.CreateRole(mallory, &chabipb.CreateRoleRequest{TenantId: tid, Name: "god", Permissions: []string{"chabi:admin"}})
	expect(t, err, codes.PermissionDenied, "forbidden")
	verified := true
	_, err = h.users.UpdateUser(mallory, &chabipb.UpdateUserRequest{TenantId: tid, Id: uid, EmailVerified: &verified})
	expect(t, err, codes.PermissionDenied, "forbidden")
	if me := must(h.account.GetMe(mallory, &chabipb.GetMeRequest{}))(t); len(me.GetRoles()) != 0 || len(me.GetPermissions()) != 0 || me.GetUser().GetEmailVerified() {
		t.Fatalf("user gained privileges: %v", me)
	}

	// Once promoted by root, the same token works immediately (roles are
	// read live) and stops working the moment the role is taken away.
	h.makeAdmin(tid, uid)
	must(h.users.ListUsers(mallory, &chabipb.ListUsersRequest{TenantId: tid}))(t)
	must(h.tenants.GetTenant(mallory, &chabipb.GetTenantRequest{TenantId: tid}))(t)
	// A tenant administrator is still not root.
	_, err = h.tenants.CreateTenant(mallory, &chabipb.CreateTenantRequest{Slug: "mine", Name: "Mine"})
	expect(t, err, codes.PermissionDenied, "forbidden")
	_, err = h.tenants.ListTenants(mallory, &chabipb.ListTenantsRequest{})
	expect(t, err, codes.PermissionDenied, "forbidden")
	suspended := "suspended"
	_, err = h.tenants.UpdateTenant(mallory, &chabipb.UpdateTenantRequest{TenantId: tid, Status: &suspended})
	expect(t, err, codes.PermissionDenied, "forbidden")
	// Only the root key sets the tenant's sign-in application.
	_, err = h.tenants.SetTenantSSOApplication(mallory, &chabipb.SetTenantSSOApplicationRequest{TenantId: tid})
	expect(t, err, codes.PermissionDenied, "forbidden")
	must(h.users.UnassignUserRole(h.root(), &chabipb.UnassignUserRoleRequest{TenantId: tid, UserId: uid, RoleId: adminRole}))(t)
	_, err = h.users.ListUsers(mallory, &chabipb.ListUsersRequest{TenantId: tid})
	expect(t, err, codes.PermissionDenied, "forbidden")
}

func TestRootAccessDisabledWithoutAdminKey(t *testing.T) {
	h := newHarness(t, func(s *setup) { s.adminKey = "" })
	_, err := h.tenants.ListTenants(h.ctx(), &chabipb.ListTenantsRequest{})
	expect(t, err, codes.Unauthenticated, "unauthenticated")
	_, err = h.tenants.ListTenants(h.root(), &chabipb.ListTenantsRequest{})
	expect(t, err, codes.Unauthenticated, "invalid_token")
	_, err = h.tenants.ListTenants(h.bearer(""), &chabipb.ListTenantsRequest{})
	expect(t, err, codes.Unauthenticated, "unauthenticated")
}

func TestCrossTenantAccessIsDenied(t *testing.T) {
	// Passkeys are on, so the passkey administration RPCs reach their access check.
	h := newHarness(t, func(s *setup) { withPasskeys(true)(s); withWebhooks(&hookSender{})(s) })
	tidA, clientA := h.tenant("acme")
	tidB, clientB := h.tenant("beta")
	adminID, adminTok := h.user(clientA, "admin@example.com")
	h.makeAdmin(tidA, adminID)
	victim, victimTok := h.user(clientB, "victim@example.com")
	admin := h.bearer(adminTok.GetAccessToken())
	appB := appID(t, h, tidB, clientB.id)
	sessB := victimTok.GetSessionId()

	must(h.users.ListUsers(admin, &chabipb.ListUsersRequest{TenantId: tidA}))(t) // sanity: A's admin works in A

	// Tenant B named in the request: every management RPC refuses.
	for _, m := range methodsOf(managementFiles) {
		t.Run(string(m.Name()), func(t *testing.T) {
			expect(t, h.invoke(admin, m, tidB), codes.PermissionDenied, "forbidden")
		})
	}
	// No tenant named means the server-wide webhooks, which are the root
	// administrator's, not those of the caller's own tenant.
	webhooks := methodsOf([]protoreflect.FileDescriptor{chabipb.File_chabi_v1_webhook_proto})
	if len(webhooks) != 9 {
		t.Fatalf("WebhookService has %d RPCs, want 9", len(webhooks))
	}
	for _, m := range webhooks {
		t.Run(string(m.Name())+" without a tenant", func(t *testing.T) {
			expect(t, h.invoke(admin, m, ""), codes.PermissionDenied, "forbidden")
		})
	}
	// The same with the IDs of real resources of tenant B.
	disabled := "disabled"
	for name, call := range map[string]func() error{
		"GetTenant": func() error {
			_, err := h.tenants.GetTenant(admin, &chabipb.GetTenantRequest{TenantId: tidB})
			return err
		},
		"GetUser": func() error {
			_, err := h.users.GetUser(admin, &chabipb.GetUserRequest{TenantId: tidB, Id: victim})
			return err
		},
		"DeleteUser": func() error {
			_, err := h.users.DeleteUser(admin, &chabipb.DeleteUserRequest{TenantId: tidB, Id: victim})
			return err
		},
		"UpdateUser": func() error {
			_, err := h.users.UpdateUser(admin, &chabipb.UpdateUserRequest{TenantId: tidB, Id: victim, Status: &disabled})
			return err
		},
		"CreateUser": func() error {
			_, err := h.users.CreateUser(admin, &chabipb.CreateUserRequest{TenantId: tidB, Email: "plant@example.com", Password: password})
			return err
		},
		"ListEffectivePermissions": func() error {
			_, err := h.users.ListEffectivePermissions(admin, &chabipb.ListEffectivePermissionsRequest{TenantId: tidB, UserId: victim})
			return err
		},
		"ListUserPasskeys": func() error {
			_, err := h.users.ListUserPasskeys(admin, &chabipb.ListUserPasskeysRequest{TenantId: tidB, UserId: victim})
			return err
		},
		"RemoveUserPasskey": func() error {
			_, err := h.users.RemoveUserPasskey(admin, &chabipb.RemoveUserPasskeyRequest{TenantId: tidB, UserId: victim, PasskeyId: "x"})
			return err
		},
		"RotateApplicationSecret": func() error {
			_, err := h.apps.RotateApplicationSecret(admin, &chabipb.RotateApplicationSecretRequest{TenantId: tidB, Id: appB})
			return err
		},
		"RevokeSession": func() error {
			_, err := h.sessions.RevokeSession(admin, &chabipb.RevokeSessionRequest{TenantId: tidB, Id: sessB})
			return err
		},
		"CreateRole": func() error {
			_, err := h.roles.CreateRole(admin, &chabipb.CreateRoleRequest{TenantId: tidB, Name: "backdoor"})
			return err
		},
		"ListAuditEvents": func() error {
			_, err := h.audit.ListAuditEvents(admin, &chabipb.ListAuditEventsRequest{TenantId: tidB})
			return err
		},
		"ExportAuditEvents": func() error {
			_, err := h.audit.ExportAuditEvents(admin, &chabipb.ExportAuditEventsRequest{TenantId: tidB})
			return err
		},
	} {
		t.Run(name+" with real IDs", func(t *testing.T) { expect(t, call(), codes.PermissionDenied, "forbidden") })
	}

	// Own tenant in the request, tenant B's IDs in the rest: not found.
	for name, call := range map[string]func() error{
		"GetUser": func() error {
			_, err := h.users.GetUser(admin, &chabipb.GetUserRequest{TenantId: tidA, Id: victim})
			return err
		},
		"DeleteUser": func() error {
			_, err := h.users.DeleteUser(admin, &chabipb.DeleteUserRequest{TenantId: tidA, Id: victim})
			return err
		},
		"UnlockUser": func() error {
			_, err := h.users.UnlockUser(admin, &chabipb.UnlockUserRequest{TenantId: tidA, Id: victim})
			return err
		},
		"UpdateUser": func() error {
			_, err := h.users.UpdateUser(admin, &chabipb.UpdateUserRequest{TenantId: tidA, Id: victim, Status: &disabled})
			return err
		},
		"ListUserRoles": func() error {
			_, err := h.users.ListUserRoles(admin, &chabipb.ListUserRolesRequest{TenantId: tidA, UserId: victim})
			return err
		},
		"ListEffectivePermissions": func() error {
			_, err := h.users.ListEffectivePermissions(admin, &chabipb.ListEffectivePermissionsRequest{TenantId: tidA, UserId: victim})
			return err
		},
		"ListUserPasskeys": func() error {
			_, err := h.users.ListUserPasskeys(admin, &chabipb.ListUserPasskeysRequest{TenantId: tidA, UserId: victim})
			return err
		},
		"RemoveUserPasskey": func() error {
			_, err := h.users.RemoveUserPasskey(admin, &chabipb.RemoveUserPasskeyRequest{TenantId: tidA, UserId: victim, PasskeyId: "x"})
			return err
		},
		// A's admin role cannot be granted to B's user.
		"AssignUserRole": func() error {
			_, err := h.users.AssignUserRole(admin, &chabipb.AssignUserRoleRequest{TenantId: tidA, UserId: victim, RoleId: h.adminRole(tidA)})
			return err
		},
		"GetApplication": func() error {
			_, err := h.apps.GetApplication(admin, &chabipb.GetApplicationRequest{TenantId: tidA, Id: appB})
			return err
		},
		"DeleteApplication": func() error {
			_, err := h.apps.DeleteApplication(admin, &chabipb.DeleteApplicationRequest{TenantId: tidA, Id: appB})
			return err
		},
		"RotateApplicationSecret": func() error {
			_, err := h.apps.RotateApplicationSecret(admin, &chabipb.RotateApplicationSecretRequest{TenantId: tidA, Id: appB})
			return err
		},
		"RevokeSession": func() error {
			_, err := h.sessions.RevokeSession(admin, &chabipb.RevokeSessionRequest{TenantId: tidA, Id: sessB})
			return err
		},
		"RevokeMySession": func() error {
			_, err := h.account.RevokeMySession(admin, &chabipb.RevokeMySessionRequest{SessionId: sessB})
			return err
		},
	} {
		t.Run(name+" with foreign IDs", func(t *testing.T) { expect(t, call(), codes.NotFound, "not_found") })
	}

	// A generic sign-in provider is its tenant's: another tenant's
	// administrator cannot read, change or delete it, and another tenant's
	// application cannot start a sign-in at it.
	t.Run("generic provider", func(t *testing.T) {
		h := newGenericHarness(t, true)
		made := must(h.putOIDC("acme-sso", h.oidcRequest()))(t)
		otherTenant, otherClient := h.tenant("beta")
		otherAdmin, otherTok := h.user(otherClient, "admin@example.com")
		h.makeAdmin(otherTenant, otherAdmin)
		other := h.bearer(otherTok.GetAccessToken())
		if l := must(h.idp.ListIdentityProviders(other, &chabipb.ListIdentityProvidersRequest{TenantId: otherTenant}))(t); len(l.GetIdentityProviders()) != 0 {
			t.Fatalf("the other tenant's own providers: %v", l)
		}
		off, create := false, h.oidcRequest()
		create.TenantId, create.Provider = h.tenantID, "other-sso"
		_, err := h.idp.SetIdentityProvider(other, &chabipb.SetIdentityProviderRequest{TenantId: h.tenantID, Provider: "acme-sso", Enabled: &off})
		expect(t, err, codes.PermissionDenied, "forbidden")
		_, err = h.idp.SetIdentityProvider(other, create)
		expect(t, err, codes.PermissionDenied, "forbidden")
		_, err = h.idp.ListIdentityProviders(other, &chabipb.ListIdentityProvidersRequest{TenantId: h.tenantID})
		expect(t, err, codes.PermissionDenied, "forbidden")
		_, err = h.idp.DeleteIdentityProvider(other, &chabipb.DeleteIdentityProviderRequest{TenantId: h.tenantID, Provider: "acme-sso"})
		expect(t, err, codes.PermissionDenied, "forbidden")
		if l := h.providers(); len(l) != 1 || !proto.Equal(l[0], made) {
			t.Fatalf("refused calls changed %v to %v", made, l)
		}
		must(h.apps.UpdateApplication(h.root(), &chabipb.UpdateApplicationRequest{TenantId: otherTenant, Id: appID(t, h.harness, otherTenant, otherClient.id),
			RedirectUris: &chabipb.StringList{Values: []string{socialCallback}}}))(t)
		_, err = h.auth.StartExternalLogin(h.basic(otherClient), &chabipb.StartExternalLoginRequest{Provider: "acme-sso", RedirectUri: socialCallback})
		expect(t, err, codes.AlreadyExists, "provider_not_configured")
	})

	// Tokens do not cross tenants through the auth RPCs either.
	_, err := h.auth.Refresh(h.basic(clientB), &chabipb.RefreshRequest{RefreshToken: adminTok.GetRefreshToken()})
	expect(t, err, codes.Unauthenticated, "invalid_refresh_token")
	if in := must(h.auth.Introspect(h.basic(clientB), &chabipb.IntrospectRequest{Token: adminTok.GetAccessToken()}))(t); in.GetActive() || in.GetSubject() != "" {
		t.Fatalf("tenant B introspected tenant A's token: %v", in)
	}
	_, err = h.auth.Login(h.basic(clientB), &chabipb.LoginRequest{Email: "admin@example.com", Password: password})
	expect(t, err, codes.Unauthenticated, "invalid_credentials")
	// Tenant A's application cannot end a session of tenant B, and the
	// answer does not say that the token exists.
	for _, token := range []string{victimTok.GetRefreshToken(), victimTok.GetAccessToken()} {
		for _, hint := range []string{"", "access_token", "refresh_token"} {
			must(h.oauth.Revoke(h.basic(clientA), &chabipb.RevokeRequest{Token: token, TokenTypeHint: hint}))(t)
		}
	}

	// Nothing above harmed the victim.
	if me := must(h.account.GetMe(h.bearer(victimTok.GetAccessToken()), &chabipb.GetMeRequest{}))(t); me.GetUser().GetStatus() != "active" {
		t.Fatalf("victim: %v", me)
	}
	must(h.auth.Refresh(h.basic(clientB), &chabipb.RefreshRequest{RefreshToken: victimTok.GetRefreshToken()}))(t)
	if list := must(h.users.ListUsers(h.root(), &chabipb.ListUsersRequest{TenantId: tidB}))(t); list.GetTotal() != 1 {
		t.Fatalf("tenant B's users changed: %v", list)
	}
	if list := must(h.roles.ListRoles(h.root(), &chabipb.ListRolesRequest{TenantId: tidB}))(t); list.GetTotal() != 1 {
		t.Fatalf("tenant B's roles changed: %v", list)
	}

	// Tenant A's policy (R11): tenant B's administrator, a plain user of A
	// and an anonymous caller can neither read nor change it, and their
	// attempts change nothing. A's administrator and root can do both; A's
	// administrator still cannot change the tenant itself.
	adminB, tokB := h.user(clientB, "admin-b@example.com")
	h.makeAdmin(tidB, adminB)
	accessB := h.bearer(tokB.GetAccessToken())
	must(h.tenants.GetTenantPolicy(accessB, &chabipb.GetTenantPolicyRequest{TenantId: tidB}))(t) // sanity: B's admin works in B
	_, plainTok := h.user(clientA, "plain@example.com")
	thirty := int32(30)
	for _, c := range []struct {
		who    string
		ctx    context.Context
		code   codes.Code
		reason string
	}{
		{"tenant B's administrator", accessB, codes.PermissionDenied, "forbidden"},
		{"a plain user of tenant A", h.bearer(plainTok.GetAccessToken()), codes.PermissionDenied, "forbidden"},
		{"an anonymous caller", h.ctx(), codes.Unauthenticated, "unauthenticated"},
	} {
		t.Run("policy by "+c.who, func(t *testing.T) {
			_, err := h.tenants.GetTenantPolicy(c.ctx, &chabipb.GetTenantPolicyRequest{TenantId: tidA})
			expect(t, err, c.code, c.reason)
			_, err = h.tenants.UpdateTenantPolicy(c.ctx, &chabipb.UpdateTenantPolicyRequest{TenantId: tidA, PasswordMinLength: &thirty})
			expect(t, err, c.code, c.reason)
		})
	}
	_, err = h.tenants.GetTenantPolicy(admin, &chabipb.GetTenantPolicyRequest{TenantId: tidB})
	expect(t, err, codes.PermissionDenied, "forbidden")
	_, err = h.tenants.UpdateTenantPolicy(admin, &chabipb.UpdateTenantPolicyRequest{TenantId: tidB, PasswordMinLength: &thirty})
	expect(t, err, codes.PermissionDenied, "forbidden")
	must(h.tenants.GetTenantPolicy(admin, &chabipb.GetTenantPolicyRequest{TenantId: tidA}))(t)
	twenty, three := int32(20), int32(3)
	must(h.tenants.UpdateTenantPolicy(admin, &chabipb.UpdateTenantPolicyRequest{TenantId: tidA, PasswordMinLength: &twenty}))(t)
	must(h.tenants.UpdateTenantPolicy(h.root(), &chabipb.UpdateTenantPolicyRequest{TenantId: tidA, MaxFailedLogins: &three}))(t)
	name := "Mine now"
	_, err = h.tenants.UpdateTenant(admin, &chabipb.UpdateTenantRequest{TenantId: tidA, Name: &name})
	expect(t, err, codes.PermissionDenied, "forbidden")
	polA := must(h.tenants.GetTenantPolicy(h.root(), &chabipb.GetTenantPolicyRequest{TenantId: tidA}))(t).GetPolicy()
	polB := must(h.tenants.GetTenantPolicy(h.root(), &chabipb.GetTenantPolicyRequest{TenantId: tidB}))(t).GetPolicy()
	if policyValues(polA) != "off 20 3 0" || policyValues(polB) != "off 0 0 0" {
		t.Fatalf("the policies are not what A's administrator and root set:\nA: %v\nB: %v", polA, polB)
	}

	// Application roles stay in their tenant. (Last: it adds a role to each
	// tenant, and the cases above count the roles.) B's application holds a
	// role of B; A's administrator can neither see, add nor remove it.
	newRole := func(tid string) string {
		t.Helper()
		return must(h.roles.CreateRole(h.root(), &chabipb.CreateRoleRequest{TenantId: tid, Name: "clerk"}))(t).GetRole().GetId()
	}
	clerkA, clerkB := newRole(tidA), newRole(tidB)
	appA := appID(t, h, tidA, clientA.id)
	must(h.apps.AssignApplicationRole(h.root(), &chabipb.AssignApplicationRoleRequest{TenantId: tidB, ApplicationId: appB, RoleId: clerkB}))(t)
	for _, c := range []struct {
		tenant string
		code   codes.Code
		reason string
	}{{tidB, codes.PermissionDenied, "forbidden"}, {tidA, codes.NotFound, "not_found"}} {
		_, err := h.apps.ListApplicationRoles(admin, &chabipb.ListApplicationRolesRequest{TenantId: c.tenant, ApplicationId: appB})
		expect(t, err, c.code, c.reason)
		_, err = h.apps.ListApplicationEffectivePermissions(admin, &chabipb.ListApplicationEffectivePermissionsRequest{TenantId: c.tenant, ApplicationId: appB})
		expect(t, err, c.code, c.reason)
		_, err = h.apps.AssignApplicationRole(admin, &chabipb.AssignApplicationRoleRequest{TenantId: c.tenant, ApplicationId: appB, RoleId: clerkA})
		expect(t, err, c.code, c.reason)
		_, err = h.apps.UnassignApplicationRole(admin, &chabipb.UnassignApplicationRoleRequest{TenantId: c.tenant, ApplicationId: appB, RoleId: clerkB})
		expect(t, err, c.code, c.reason)
	}
	_, err = h.apps.AssignApplicationRole(admin, &chabipb.AssignApplicationRoleRequest{TenantId: tidA, ApplicationId: appA, RoleId: clerkB})
	expect(t, err, codes.NotFound, "not_found")
	if r := must(h.apps.ListApplicationRoles(admin, &chabipb.ListApplicationRolesRequest{TenantId: tidA, ApplicationId: appA}))(t); len(r.GetRoles()) != 0 {
		t.Fatalf("A's application got a role: %v", r)
	}
	if r := must(h.apps.ListApplicationRoles(h.root(), &chabipb.ListApplicationRolesRequest{TenantId: tidB, ApplicationId: appB}))(t); len(r.GetRoles()) != 1 || r.GetRoles()[0].GetId() != clerkB {
		t.Fatalf("B's application roles changed: %v", r)
	}

	// Groups stay in their tenant, by the same two rules, with real IDs. B's
	// group has a role of B and the victim as its member.
	newGroup := func(tid string) string {
		t.Helper()
		return must(h.groups.CreateGroup(h.root(), &chabipb.CreateGroupRequest{TenantId: tid, Name: "crew"}))(t).GetGroup().GetId()
	}
	crewA, crewB := newGroup(tidA), newGroup(tidB)
	must(h.groups.AssignGroupRole(h.root(), &chabipb.AssignGroupRoleRequest{TenantId: tidB, GroupId: crewB, RoleId: clerkB}))(t)
	must(h.groups.AddGroupMember(h.root(), &chabipb.AddGroupMemberRequest{TenantId: tidB, GroupId: crewB, UserId: victim}))(t)
	taken := "taken-over"
	for _, c := range []struct {
		tenant string
		code   codes.Code
		reason string
	}{{tidB, codes.PermissionDenied, "forbidden"}, {tidA, codes.NotFound, "not_found"}} {
		for name, call := range map[string]func() error{
			"GetGroup": func() error {
				_, err := h.groups.GetGroup(admin, &chabipb.GetGroupRequest{TenantId: c.tenant, Id: crewB})
				return err
			},
			"UpdateGroup": func() error {
				_, err := h.groups.UpdateGroup(admin, &chabipb.UpdateGroupRequest{TenantId: c.tenant, Id: crewB, Name: &taken})
				return err
			},
			"DeleteGroup": func() error {
				_, err := h.groups.DeleteGroup(admin, &chabipb.DeleteGroupRequest{TenantId: c.tenant, Id: crewB})
				return err
			},
			"AssignGroupRole": func() error {
				_, err := h.groups.AssignGroupRole(admin, &chabipb.AssignGroupRoleRequest{TenantId: c.tenant, GroupId: crewB, RoleId: clerkA})
				return err
			},
			"UnassignGroupRole": func() error {
				_, err := h.groups.UnassignGroupRole(admin, &chabipb.UnassignGroupRoleRequest{TenantId: c.tenant, GroupId: crewB, RoleId: clerkB})
				return err
			},
			"ListGroupRoles": func() error {
				_, err := h.groups.ListGroupRoles(admin, &chabipb.ListGroupRolesRequest{TenantId: c.tenant, GroupId: crewB})
				return err
			},
			"AddGroupMember": func() error {
				_, err := h.groups.AddGroupMember(admin, &chabipb.AddGroupMemberRequest{TenantId: c.tenant, GroupId: crewB, UserId: adminID})
				return err
			},
			"RemoveGroupMember": func() error {
				_, err := h.groups.RemoveGroupMember(admin, &chabipb.RemoveGroupMemberRequest{TenantId: c.tenant, GroupId: crewB, UserId: victim})
				return err
			},
			"ListGroupMembers": func() error {
				_, err := h.groups.ListGroupMembers(admin, &chabipb.ListGroupMembersRequest{TenantId: c.tenant, GroupId: crewB})
				return err
			},
			"ListUserGroups": func() error {
				_, err := h.groups.ListUserGroups(admin, &chabipb.ListUserGroupsRequest{TenantId: c.tenant, UserId: victim})
				return err
			},
		} {
			t.Run(name+" of tenant B's group: "+c.reason, func(t *testing.T) { expect(t, call(), c.code, c.reason) })
		}
	}
	// Nor does A's own group take a role or a user of B.
	_, err = h.groups.AssignGroupRole(admin, &chabipb.AssignGroupRoleRequest{TenantId: tidA, GroupId: crewA, RoleId: clerkB})
	expect(t, err, codes.NotFound, "not_found")
	_, err = h.groups.AddGroupMember(admin, &chabipb.AddGroupMemberRequest{TenantId: tidA, GroupId: crewA, UserId: victim})
	expect(t, err, codes.NotFound, "not_found")
	if l := must(h.groups.ListGroups(admin, &chabipb.ListGroupsRequest{TenantId: tidA}))(t); l.GetTotal() != 1 || l.GetGroups()[0].GetId() != crewA {
		t.Fatalf("A's groups: %v", l)
	}
	if g := must(h.groups.ListUserGroups(h.root(), &chabipb.ListUserGroupsRequest{TenantId: tidB, UserId: victim}))(t).GetGroups(); len(g) != 1 || g[0].GetId() != crewB || g[0].GetName() != "crew" {
		t.Fatalf("the victim's groups changed: %v", g)
	}
	if r := must(h.groups.ListGroupRoles(h.root(), &chabipb.ListGroupRolesRequest{TenantId: tidB, GroupId: crewB}))(t).GetRoles(); len(r) != 1 || r[0].GetId() != clerkB {
		t.Fatalf("the roles of B's group changed: %v", r)
	}
	if m := must(h.groups.ListGroupMembers(h.root(), &chabipb.ListGroupMembersRequest{TenantId: tidB, GroupId: crewB}))(t); m.GetTotal() != 1 {
		t.Fatalf("the members of B's group changed: %v", m)
	}

	// Nor can A's administrator decide whether B's application needs DPoP.
	on := true
	requireDPoP := func(tenantID, id string) error {
		_, err := h.apps.UpdateApplication(admin, &chabipb.UpdateApplicationRequest{TenantId: tenantID, Id: id, RequireDpop: &on})
		return err
	}
	expect(t, requireDPoP(tidB, appB), codes.PermissionDenied, "forbidden")
	expect(t, requireDPoP(tidA, appB), codes.NotFound, "not_found")
	_, err = h.apps.CreateApplication(admin, &chabipb.CreateApplicationRequest{TenantId: tidB, Name: "evil", RequireDpop: true})
	expect(t, err, codes.PermissionDenied, "forbidden")
	if r := must(h.apps.ListApplications(h.root(), &chabipb.ListApplicationsRequest{TenantId: tidB}))(t); r.GetTotal() != 1 || r.GetApplications()[0].GetRequireDpop() {
		t.Fatalf("B's applications changed: %v", r)
	}
	// A's administrator decides it for A.
	if err := requireDPoP(tidA, appA); err != nil {
		t.Fatal(err)
	}
}

// TestNoStoredSecretInTheAPI checks the API definition itself: no message
// can carry a hash, and secrets and passwords only ever travel towards the
// server, except for the two responses that hand out a new client secret, the two
// that hand out a new webhook signing secret, the two that can hand out the token
// of an invitation and
// the two that hand out a new authenticator app secret. password_min_length
// is a tenant's policy: a length, or its range.
func TestNoStoredSecretInTheAPI(t *testing.T) {
	secretResponses := map[protoreflect.Name]bool{"CreateApplicationResponse": true, "RotateApplicationSecretResponse": true}
	policyMessages := map[protoreflect.Name]bool{"Tenant": true, "TenantPolicy": true, "TenantPolicyValues": true, "TenantPolicyLimits": true}
	seen, totpSecrets, hookSecrets, inviteTokens := 0, 0, 0, 0
	for _, f := range allFiles {
		for i := 0; i < f.Messages().Len(); i++ {
			msg := f.Messages().Get(i)
			isRequest := strings.HasSuffix(string(msg.Name()), "Request")
			for j := 0; j < msg.Fields().Len(); j++ {
				field := string(msg.Fields().Get(j).Name())
				switch {
				case strings.Contains(field, "hash"):
					t.Errorf("%s.%s: a hash must never be part of the API", msg.Name(), field)
				case strings.Contains(field, "lease"):
					t.Errorf("%s.%s: a delivery's lease is the workers' own", msg.Name(), field)
				case (msg.Name() == "CreateWebhookResponse" || msg.Name() == "RotateWebhookSecretResponse") && field == "secret":
					hookSecrets++
				case (msg.Name() == "CreateInvitationResponse" || msg.Name() == "ResendInvitationResponse") && field == "token":
					inviteTokens++
				case strings.Contains(string(msg.Name()), "Invitation") && !isRequest && strings.Contains(field, "token"):
					t.Errorf("%s.%s: only create and resend may return the token of an invitation", msg.Name(), field)
				case msg.Name() == "Webhook" && field == "previous_secret_until": // a time: when the old secret ends
				case (msg.Name() == "BeginTOTPResponse" || msg.Name() == "BeginMFAEnrollmentResponse") && field == "secret":
					totpSecrets++
				case field == "password_min_length" && policyMessages[msg.Name()]:
				case msg.Name() == "IdentityProvider" && field == "client_secret_set": // a bool: whether a secret is stored
				case strings.Contains(field, "secret") && !isRequest && !secretResponses[msg.Name()]:
					t.Errorf("%s.%s: only create and rotate may return a client secret", msg.Name(), field)
				case strings.Contains(field, "password") && !isRequest:
					t.Errorf("%s.%s: a password must never be returned", msg.Name(), field)
				case strings.Contains(field, "token") && msg.Name() == "Device":
					t.Errorf("%s.%s: a device token is shown only once, in DeviceGrant", msg.Name(), field)
				}
				if field == "client_secret" && secretResponses[msg.Name()] {
					seen++
				}
			}
		}
	}
	if seen != len(secretResponses) {
		t.Fatalf("found client_secret in %d responses, want %d", seen, len(secretResponses))
	}
	if hookSecrets != 2 {
		t.Fatal("CreateWebhookResponse or RotateWebhookSecretResponse has no secret field")
	}
	if inviteTokens != 2 {
		t.Fatal("CreateInvitationResponse or ResendInvitationResponse has no token field")
	}
	if totpSecrets != 2 {
		t.Fatal("BeginTOTPResponse or BeginMFAEnrollmentResponse has no secret field")
	}
}

func TestCredentialRPCsAreThrottled(t *testing.T) {
	clock := testutil.NewClock() // stands still unless advanced
	limiter := ratelimit.New(60, 5)
	limiter.SetClock(clock.Now)
	h := newHarness(t, withSocialKey(func(s *setup) { withPasskeys(true)(s); s.limiter = limiter }))
	_, c := h.tenant("acme")

	limited := 0
	for i := 0; i < 12; i++ {
		_, err := h.auth.Login(h.basic(c), &chabipb.LoginRequest{Email: "ada@example.com", Password: "nope nope nope"})
		if status.Code(err) == codes.ResourceExhausted {
			limited++
			if md := expect(t, err, codes.ResourceExhausted, "rate_limited"); md["retry_after_seconds"] == "" {
				t.Fatalf("rate limit error has no retry_after_seconds: %v", md)
			}
		} else {
			expect(t, err, codes.Unauthenticated, "invalid_credentials")
		}
	}
	if limited != 7 {
		t.Fatalf("%d of 12 calls were limited, want 7 (burst of 5)", limited)
	}

	// With the budget spent, every RPC that takes credentials is refused
	// before it looks at them...
	credential := methodsOf(credentialFiles)
	if len(credential) != 33 {
		t.Fatalf("AuthService, OAuthService and SSOService have %d RPCs, want 33", len(credential))
	}
	services := len(credential)
	if m := chabipb.File_chabi_v1_oauth_proto.Services().ByName("OAuthService").Methods().ByName("Revoke"); m == nil {
		t.Fatal("OAuthService.Revoke is not among the throttled RPCs")
	}
	// So are the account RPCs that take the current password or an MFA code,
	// or can be used to guess at the password.
	account := map[protoreflect.Name]bool{"BeginTOTP": true, "ConfirmTOTP": true, "RegenerateRecoveryCodes": true,
		"DisableMFA": true, "ChangePassword": true, "ListMyWebAuthnCredentials": true, "BeginWebAuthnRegistration": true,
		"ConfirmWebAuthnRegistration": true, "RemoveWebAuthnCredential": true,
		"ListMyPasskeys": true, "BeginPasskeyRegistration": true, "ConfirmPasskeyRegistration": true,
		"RemovePasskey":     true,
		"StartExternalLink": true, "FinishExternalLink": true, "UnlinkExternalIdentity": true,
		"StartOPAQUESwitch": true, "FinishOPAQUESwitch": true}
	var unlimited []protoreflect.MethodDescriptor
	for _, m := range methodsOf(accountFiles) {
		if account[m.Name()] {
			credential = append(credential, m)
		} else {
			unlimited = append(unlimited, m)
		}
	}
	if len(credential) != services+len(account) {
		t.Fatalf("found %d of the %d account RPCs", len(credential)-services, len(account))
	}
	// The two webhook RPCs that make the server send a request share the limit.
	sending := map[protoreflect.Name]bool{"TestWebhook": true, "RedeliverWebhook": true}
	for _, m := range methodsOf(managementFiles) {
		if sending[m.Name()] {
			credential = append(credential, m)
		} else {
			unlimited = append(unlimited, m)
		}
	}
	if len(credential) != services+len(account)+len(sending) {
		t.Fatal("TestWebhook or RedeliverWebhook is missing")
	}
	for _, m := range credential {
		t.Run(string(m.Name()), func(t *testing.T) {
			expect(t, h.invoke(h.basic(c), m, ""), codes.ResourceExhausted, "rate_limited")
		})
	}
	// ...and nothing else is limited.
	for _, m := range unlimited {
		t.Run(string(m.Name()), func(t *testing.T) {
			expect(t, h.invoke(h.ctx(), m, ""), codes.Unauthenticated, "unauthenticated")
		})
	}
	must(h.tenants.ListTenants(h.root(), &chabipb.ListTenantsRequest{}))(t)
	must(healthpb.NewHealthClient(h.conn).Check(h.ctx(), &healthpb.HealthCheckRequest{}))(t)

	// The budget refills with time.
	clock.Advance(time.Minute)
	_, err := h.auth.Login(h.basic(c), &chabipb.LoginRequest{Email: "ada@example.com", Password: "nope nope nope"})
	expect(t, err, codes.Unauthenticated, "invalid_credentials")
}

// faultyStore is a store whose tenant listing can be made to fail, panic,
// hang until the call is abandoned, or wait until released, to see what the
// transport does with it.
type faultyStore struct {
	store.Store
	mode    atomic.Value  // "", "fail", "panic", "hang" or "wait"
	entered chan struct{} // receives when a "wait" call has started
	release chan struct{} // closed to let "wait" calls finish
}

func newFaultyStore() *faultyStore {
	return &faultyStore{Store: memory.New(), entered: make(chan struct{}, 1), release: make(chan struct{})}
}

const internalDetail = "pq: connection to db.internal:5432 refused"

func (s *faultyStore) ListTenants(ctx context.Context, p store.Page) ([]*domain.Tenant, int, error) {
	switch s.mode.Load() {
	case "fail":
		return nil, 0, errors.New(internalDetail)
	case "panic":
		panic(internalDetail)
	case "hang":
		<-ctx.Done()
		return nil, 0, ctx.Err()
	case "wait":
		s.entered <- struct{}{}
		select {
		case <-s.release:
		case <-ctx.Done():
			return nil, 0, ctx.Err()
		}
	}
	return s.Store.ListTenants(ctx, p)
}

func TestInternalErrorsAreMasked(t *testing.T) {
	st := newFaultyStore()
	h := newHarness(t, func(s *setup) { s.store = st })
	list := func(ctx context.Context) error {
		_, err := h.tenants.ListTenants(ctx, &chabipb.ListTenantsRequest{})
		return err
	}
	opaque := func(t *testing.T, err error) {
		t.Helper()
		md := expect(t, err, codes.Internal, "internal_error")
		if status.Convert(err).Message() != "an internal error occurred" || strings.Contains(err.Error(), "db.internal") || md["request_id"] == "" {
			t.Fatalf("internal error is not opaque: %v %v", err, md)
		}
	}

	t.Run("error", func(t *testing.T) {
		st.mode.Store("fail")
		opaque(t, list(h.ctx("authorization", "Bearer "+adminKey, "x-request-id", "trace-fail")))
		recs := h.logs.records(t, "unhandled error")
		if len(recs) != 1 || recs[0]["error"] != internalDetail || recs[0]["request_id"] != "trace-fail" ||
			recs[0]["method"] != "/chabi.v1.TenantService/ListTenants" || recs[0]["level"] != "ERROR" {
			t.Fatalf("the cause was not logged: %v", recs)
		}
	})

	t.Run("panic", func(t *testing.T) {
		st.mode.Store("panic")
		opaque(t, list(h.ctx("authorization", "Bearer "+adminKey, "x-request-id", "trace-panic")))
		recs := h.logs.records(t, "panic recovered")
		if len(recs) != 1 || recs[0]["panic"] != internalDetail || recs[0]["request_id"] != "trace-panic" || recs[0]["stack"] == "" {
			t.Fatalf("the panic was not logged: %v", recs)
		}
		// The server survived.
		st.mode.Store("")
		if err := list(h.root()); err != nil {
			t.Fatalf("server did not survive a panic: %v", err)
		}
	})

	t.Run("caller gives up", func(t *testing.T) {
		st.mode.Store("hang")
		before := len(h.logs.records(t, "unhandled error"))
		ctx, cancel := context.WithTimeout(h.ctx("authorization", "Bearer "+adminKey, "x-request-id", "trace-hang"), 100*time.Millisecond)
		defer cancel()
		if err := list(ctx); status.Code(err) != codes.DeadlineExceeded {
			t.Fatalf("got %v, want DeadlineExceeded", err)
		}
		// The server sees the call end, and does not report it as its own failure.
		var rec map[string]any
		for deadline := time.Now().Add(5 * time.Second); rec == nil && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			for _, r := range h.logs.records(t, "grpc request") {
				if r["request_id"] == "trace-hang" {
					rec = r
				}
			}
		}
		if rec == nil || (rec["code"] != "DeadlineExceeded" && rec["code"] != "Canceled") {
			t.Fatalf("access log of the abandoned call: %v", rec)
		}
		if len(h.logs.records(t, "unhandled error")) != before {
			t.Fatal("an abandoned call was logged as an internal error")
		}
	})
}
