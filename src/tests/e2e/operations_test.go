package e2e

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// Every operation is served over REST, GraphQL and gRPC. The table below names
// the three forms of each, and TestTransportsOfferTheSameOperations compares it
// with api/openapi.yaml, transport/graphql/schema.graphql and the proto files.
//
// A new operation needs a row with all three names. That the documents match what
// is served is tested elsewhere: the routes in internal/httpapi, the schema by
// the GraphQL library at the start, and the RPCs by TestEveryRPCIsImplemented.

// operation is one operation: the operationId of REST, "Query.field" or
// "Mutation.field" of GraphQL, and "Service.Method" of gRPC. One form can be in
// several rows, where another transport has more than one for the same thing. A
// row without all three must have a reason in why.
type operation struct{ rest, graphql, grpc, why string }

const (
	probeOnly    = "for probes and monitoring; gRPC has its own health service"
	documentOnly = "a document at a fixed address"
)

var operations = []operation{
	{"livez", "", "", probeOnly},
	{"readyz", "", "", probeOnly},
	{"healthz", "", "", probeOnly},
	{"metrics", "", "", probeOnly},
	{"jwks", "", "", documentOnly},
	{"oauthMetadata", "", "", documentOnly},
	{"oidcDiscovery", "", "", documentOnly},
	{"openapi", "", "", documentOnly},

	// Sign-up, sign-in and tokens.
	{"register", "Mutation.register", "AuthService.Register", ""},
	{"listSignUpFields", "Query.signUpFields", "AuthService.ListSignUpFields", ""},
	{"login", "Mutation.login", "AuthService.Login", ""},
	{"loginMFA", "Mutation.loginMfa", "AuthService.LoginMFA", ""},
	{"beginMFAEnrollment", "Mutation.beginMfaEnrollment", "AuthService.BeginMFAEnrollment", ""},
	{"beginWebAuthnLogin", "Mutation.beginWebauthnLogin", "AuthService.BeginWebAuthnLogin", ""},
	{"beginPasskeyLogin", "Mutation.beginPasskeyLogin", "AuthService.BeginPasskeyLogin", ""},
	{"finishPasskeyLogin", "Mutation.finishPasskeyLogin", "AuthService.FinishPasskeyLogin", ""},
	{"refresh", "Mutation.refresh", "AuthService.Refresh", ""},
	{"logout", "Mutation.logout", "AuthService.Logout", ""},
	{"introspect", "Query.introspectToken", "AuthService.Introspect", ""},
	{"requestEmailVerification", "Mutation.requestEmailVerification", "AuthService.RequestEmailVerification", ""},
	{"confirmEmail", "Mutation.confirmEmail", "AuthService.ConfirmEmail", ""},
	{"forgotPassword", "Mutation.forgotPassword", "AuthService.ForgotPassword", ""},
	{"resetPassword", "Mutation.resetPassword", "AuthService.ResetPassword", ""},
	{"opaqueLoginStart", "Mutation.startOpaqueLogin", "AuthService.StartOPAQUELogin", ""},
	{"opaqueLoginFinish", "Mutation.finishOpaqueLogin", "AuthService.FinishOPAQUELogin", ""},
	{"opaqueRegisterStart", "Mutation.startOpaqueRegister", "AuthService.StartOPAQUERegister", ""},
	{"opaqueRegisterFinish", "Mutation.finishOpaqueRegister", "AuthService.FinishOPAQUERegister", ""},
	{"opaqueResetStart", "Mutation.startOpaqueReset", "AuthService.StartOPAQUEReset", ""},
	{"opaqueResetFinish", "Mutation.finishOpaqueReset", "AuthService.FinishOPAQUEReset", ""},
	{"inspectInvitation", "Mutation.inspectInvitation", "AuthService.InspectInvitation", ""},
	{"acceptInvitation", "Mutation.acceptInvitation", "AuthService.AcceptInvitation", ""},
	{"opaqueInvitationStart", "Mutation.startOpaqueInvitation", "AuthService.StartOPAQUEInvitation", ""},
	{"opaqueInvitationFinish", "Mutation.finishOpaqueInvitation", "AuthService.FinishOPAQUEInvitation", ""},
	{"startExternalSignIn", "Mutation.startExternalLogin", "AuthService.StartExternalLogin", ""},
	{"finishExternalSignIn", "Mutation.finishExternalLogin", "AuthService.FinishExternalLogin", ""},

	// OAuth and shared sign-in.
	{"authorize", "Mutation.authorize", "OAuthService.Authorize", ""},
	{"oauthToken", "Mutation.token", "OAuthService.Token", ""},
	{"oauthRevoke", "Mutation.revokeToken", "OAuthService.Revoke", ""},
	{"oauthIntrospect", "Query.introspectToken", "AuthService.Introspect", ""}, // the form of RFC 7662 is REST's only
	{"userinfo", "Query.userinfo", "OAuthService.UserInfo", ""},
	{"ssoAuthorize", "Mutation.ssoAuthorize", "SSOService.Authorize", ""},
	{"ssoLogout", "Mutation.ssoLogout", "SSOService.Logout", ""},

	// The signed-in user.
	{"getMe", "Query.me", "AccountService.GetMe", ""},
	{"updateMe", "Mutation.updateMe", "AccountService.UpdateMe", ""},
	{"changePassword", "Mutation.changePassword", "AccountService.ChangePassword", ""},
	{"opaqueSwitchStart", "Mutation.startOpaqueSwitch", "AccountService.StartOPAQUESwitch", ""},
	{"opaqueSwitchFinish", "Mutation.finishOpaqueSwitch", "AccountService.FinishOPAQUESwitch", ""},
	{"getMyMFA", "Query.myMfa", "AccountService.GetMyMFA", ""},
	{"beginTOTP", "Mutation.beginTotp", "AccountService.BeginTOTP", ""},
	{"confirmTOTP", "Mutation.confirmTotp", "AccountService.ConfirmTOTP", ""},
	{"regenerateRecoveryCodes", "Mutation.regenerateRecoveryCodes", "AccountService.RegenerateRecoveryCodes", ""},
	{"disableMFA", "Mutation.disableMfa", "AccountService.DisableMFA", ""},
	{"listMyWebAuthnCredentials", "Query.myWebauthnCredentials", "AccountService.ListMyWebAuthnCredentials", ""},
	{"beginWebAuthnRegistration", "Mutation.beginWebauthnRegistration", "AccountService.BeginWebAuthnRegistration", ""},
	{"confirmWebAuthnRegistration", "Mutation.confirmWebauthnRegistration", "AccountService.ConfirmWebAuthnRegistration", ""},
	{"removeWebAuthnCredential", "Mutation.removeWebauthnCredential", "AccountService.RemoveWebAuthnCredential", ""},
	{"listMyPasskeys", "Query.myPasskeys", "AccountService.ListMyPasskeys", ""},
	{"beginPasskeyRegistration", "Mutation.beginPasskeyRegistration", "AccountService.BeginPasskeyRegistration", ""},
	{"confirmPasskeyRegistration", "Mutation.confirmPasskeyRegistration", "AccountService.ConfirmPasskeyRegistration", ""},
	{"removeMyPasskey", "Mutation.removePasskey", "AccountService.RemovePasskey", ""},
	{"listExternalIdentities", "Query.myExternalIdentities", "AccountService.ListMyExternalIdentities", ""},
	{"startExternalLink", "Mutation.startExternalLink", "AccountService.StartExternalLink", ""},
	{"finishExternalLink", "Mutation.finishExternalLink", "AccountService.FinishExternalLink", ""},
	{"removeExternalIdentity", "Mutation.unlinkExternalIdentity", "AccountService.UnlinkExternalIdentity", ""},
	{"listMySessions", "Query.mySessions", "AccountService.ListMySessions", ""},
	{"revokeMySession", "Mutation.revokeMySession", "AccountService.RevokeMySession", ""},
	{"listMyDevices", "Query.myDevices", "AccountService.ListMyDevices", ""},
	{"renameMyDevice", "Mutation.renameMyDevice", "AccountService.RenameMyDevice", ""},
	{"removeMyDevice", "Mutation.removeMyDevice", "AccountService.RemoveMyDevice", ""},
	{"forgetRememberedDevices", "Mutation.forgetRememberedDevices", "AccountService.ForgetRememberedDevices", ""},

	// Tenants and applications.
	{"createTenant", "Mutation.createTenant", "TenantService.CreateTenant", ""},
	{"listTenants", "Query.tenants", "TenantService.ListTenants", ""},
	{"getTenant", "Query.tenant", "TenantService.GetTenant", ""},
	{"updateTenant", "Mutation.updateTenant", "TenantService.UpdateTenant", ""},
	{"getTenantPolicy", "Query.tenantPolicy", "TenantService.GetTenantPolicy", ""},
	{"updateTenantPolicy", "Mutation.updateTenantPolicy", "TenantService.UpdateTenantPolicy", ""},
	{"setTenantSSOApplication", "Mutation.setTenantSSOApplication", "TenantService.SetTenantSSOApplication", ""},
	{"createApplication", "Mutation.createApplication", "ApplicationService.CreateApplication", ""},
	{"listApplications", "Query.applications", "ApplicationService.ListApplications", ""},
	{"getApplication", "Query.application", "ApplicationService.GetApplication", ""},
	{"updateApplication", "Mutation.updateApplication", "ApplicationService.UpdateApplication", ""},
	{"deleteApplication", "Mutation.deleteApplication", "ApplicationService.DeleteApplication", ""},
	{"setApplicationSSO", "Mutation.setApplicationSSO", "ApplicationService.SetApplicationSSO", ""},
	{"rotateApplicationSecret", "Mutation.rotateApplicationSecret", "ApplicationService.RotateApplicationSecret", ""},
	{"listApplicationRoles", "Query.applicationRoles", "ApplicationService.ListApplicationRoles", ""},
	{"listApplicationEffectivePermissions", "Query.applicationEffectivePermissions", "ApplicationService.ListApplicationEffectivePermissions", ""},
	{"assignApplicationRole", "Mutation.assignApplicationRole", "ApplicationService.AssignApplicationRole", ""},
	{"unassignApplicationRole", "Mutation.unassignApplicationRole", "ApplicationService.UnassignApplicationRole", ""},
	{"listIdentityProviders", "Query.identityProviders", "IdentityProviderService.ListIdentityProviders", ""},
	{"setIdentityProvider", "Mutation.setIdentityProvider", "IdentityProviderService.SetIdentityProvider", ""},
	{"deleteIdentityProvider", "Mutation.deleteIdentityProvider", "IdentityProviderService.DeleteIdentityProvider", ""},

	// Users.
	{"createUser", "Mutation.createUser", "UserService.CreateUser", ""},
	{"listUsers", "Query.users", "UserService.ListUsers", ""},
	{"getUser", "Query.user", "UserService.GetUser", ""},
	{"updateUser", "Mutation.updateUser", "UserService.UpdateUser", ""},
	{"deleteUser", "Mutation.deleteUser", "UserService.DeleteUser", ""},
	{"unlockUser", "Mutation.unlockUser", "UserService.UnlockUser", ""},
	{"resetUserMFA", "Mutation.resetUserMfa", "UserService.ResetUserMFA", ""},
	{"endUserSSO", "Mutation.endUserSSO", "UserService.EndUserSSO", ""},
	{"listUserDevices", "Query.userDevices", "DeviceService.ListUserDevices", ""},
	{"removeUserDevice", "Mutation.removeUserDevice", "DeviceService.RemoveUserDevice", ""},
	{"listUserPasskeys", "Query.userPasskeys", "UserService.ListUserPasskeys", ""},
	{"removeUserPasskey", "Mutation.removeUserPasskey", "UserService.RemoveUserPasskey", ""},
	{"listUserRoles", "Query.userRoles", "UserService.ListUserRoles", ""},
	{"listUserGroups", "Query.userGroups", "GroupService.ListUserGroups", ""},
	{"listEffectivePermissions", "Query.effectivePermissions", "UserService.ListEffectivePermissions", ""},
	{"assignRole", "Mutation.assignRole", "UserService.AssignUserRole", ""},
	{"unassignRole", "Mutation.unassignRole", "UserService.UnassignUserRole", ""},
	{"listSessions", "Query.sessions", "SessionService.ListSessions", ""},
	{"revokeSession", "Mutation.revokeSession", "SessionService.RevokeSession", ""},

	// Roles, groups, user fields and invitations.
	{"createPermission", "Mutation.createPermission", "RoleService.CreatePermission", ""},
	{"listPermissions", "Query.permissions", "RoleService.ListPermissions", ""},
	{"deletePermission", "Mutation.deletePermission", "RoleService.DeletePermission", ""},
	{"createRole", "Mutation.createRole", "RoleService.CreateRole", ""},
	{"listRoles", "Query.roles", "RoleService.ListRoles", ""},
	{"getRole", "Query.role", "RoleService.GetRole", ""},
	{"updateRole", "Mutation.updateRole", "RoleService.UpdateRole", ""},
	{"deleteRole", "Mutation.deleteRole", "RoleService.DeleteRole", ""},
	{"setRolePermissions", "Mutation.setRolePermissions", "RoleService.SetRolePermissions", ""},
	{"createGroup", "Mutation.createGroup", "GroupService.CreateGroup", ""},
	{"listGroups", "Query.groups", "GroupService.ListGroups", ""},
	{"getGroup", "Query.group", "GroupService.GetGroup", ""},
	{"updateGroup", "Mutation.updateGroup", "GroupService.UpdateGroup", ""},
	{"deleteGroup", "Mutation.deleteGroup", "GroupService.DeleteGroup", ""},
	{"listGroupRoles", "Query.groupRoles", "GroupService.ListGroupRoles", ""},
	{"assignGroupRole", "Mutation.assignGroupRole", "GroupService.AssignGroupRole", ""},
	{"unassignGroupRole", "Mutation.unassignGroupRole", "GroupService.UnassignGroupRole", ""},
	{"listGroupMembers", "Query.groupMembers", "GroupService.ListGroupMembers", ""},
	{"addGroupMember", "Mutation.addGroupMember", "GroupService.AddGroupMember", ""},
	{"removeGroupMember", "Mutation.removeGroupMember", "GroupService.RemoveGroupMember", ""},
	{"createUserField", "Mutation.createUserField", "UserFieldService.CreateUserField", ""},
	{"listUserFields", "Query.userFields", "UserFieldService.ListUserFields", ""},
	{"getUserField", "Query.userField", "UserFieldService.GetUserField", ""},
	{"updateUserField", "Mutation.updateUserField", "UserFieldService.UpdateUserField", ""},
	{"deleteUserField", "Mutation.deleteUserField", "UserFieldService.DeleteUserField", ""},
	{"createInvitation", "Mutation.createInvitation", "InvitationService.CreateInvitation", ""},
	{"listInvitations", "Query.invitations", "InvitationService.ListInvitations", ""},
	{"getInvitation", "Query.invitation", "InvitationService.GetInvitation", ""},
	{"resendInvitation", "Mutation.resendInvitation", "InvitationService.ResendInvitation", ""},
	{"revokeInvitation", "Mutation.revokeInvitation", "InvitationService.RevokeInvitation", ""},

	// The audit trail and webhooks. REST has a second path for the server-wide
	// endpoints; the others leave the tenant out.
	{"listAuditEvents", "Query.auditEvents", "AuditService.ListAuditEvents", ""},
	{"exportAuditEvents", "Query.auditExport", "AuditService.ExportAuditEvents", ""},
	{"createWebhook", "Mutation.createWebhook", "WebhookService.CreateWebhook", ""},
	{"listWebhooks", "Query.webhooks", "WebhookService.ListWebhooks", ""},
	{"getWebhook", "Query.webhook", "WebhookService.GetWebhook", ""},
	{"updateWebhook", "Mutation.updateWebhook", "WebhookService.UpdateWebhook", ""},
	{"deleteWebhook", "Mutation.deleteWebhook", "WebhookService.DeleteWebhook", ""},
	{"rotateWebhookSecret", "Mutation.rotateWebhookSecret", "WebhookService.RotateWebhookSecret", ""},
	{"testWebhook", "Mutation.testWebhook", "WebhookService.TestWebhook", ""},
	{"listWebhookDeliveries", "Query.webhookDeliveries", "WebhookService.ListWebhookDeliveries", ""},
	{"redeliverWebhook", "Mutation.redeliverWebhook", "WebhookService.RedeliverWebhook", ""},
	{"createServerWebhook", "Mutation.createWebhook", "WebhookService.CreateWebhook", ""},
	{"listServerWebhooks", "Query.webhooks", "WebhookService.ListWebhooks", ""},
	{"getServerWebhook", "Query.webhook", "WebhookService.GetWebhook", ""},
	{"updateServerWebhook", "Mutation.updateWebhook", "WebhookService.UpdateWebhook", ""},
	{"deleteServerWebhook", "Mutation.deleteWebhook", "WebhookService.DeleteWebhook", ""},
	{"rotateServerWebhookSecret", "Mutation.rotateWebhookSecret", "WebhookService.RotateWebhookSecret", ""},
	{"testServerWebhook", "Mutation.testWebhook", "WebhookService.TestWebhook", ""},
	{"listServerWebhookDeliveries", "Query.webhookDeliveries", "WebhookService.ListWebhookDeliveries", ""},
	{"redeliverServerWebhook", "Mutation.redeliverWebhook", "WebhookService.RedeliverWebhook", ""},
}

func readSource(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

var (
	yamlMethod      = regexp.MustCompile(`^    (get|post|put|patch|delete|head|options|trace):`)
	yamlOperationID = regexp.MustCompile(`^      operationId: (\w+)\s*$`)
	graphqlText     = regexp.MustCompile(`(?s)""".*?"""|"(?:[^"\\\n]|\\.)*"|#[^\n]*`) // descriptions and comments
	graphqlRoot     = regexp.MustCompile(`(?s)\btype\s+(Query|Mutation|Subscription)\b[^{]*\{(.*?)\}`)
	graphqlArgs     = regexp.MustCompile(`(?s)\(.*?\)`)
	graphqlField    = regexp.MustCompile(`(\w+)\s*:`)
	protoComment    = regexp.MustCompile(`(?s)//[^\n]*|/\*.*?\*/`)
	protoName       = regexp.MustCompile(`\b(service|rpc)\s+(\w+)\s*[{(]`)
)

// restOperations returns the operationIds under paths. Every method has one.
func restOperations(t *testing.T) []string {
	t.Helper()
	_, paths, ok := strings.Cut(readSource(t, "../../api/openapi.yaml"), "\npaths:\n")
	if !ok {
		t.Fatal("openapi.yaml has no paths")
	}
	var ids []string
	methods := 0
	for line := range strings.Lines(paths) {
		if line[0] != ' ' && line[0] != '\n' && line[0] != '#' {
			break // the next part of the document
		}
		if yamlMethod.MatchString(line) {
			methods++
		}
		if m := yamlOperationID.FindStringSubmatch(line); m != nil {
			ids = append(ids, m[1])
		}
		if len(ids) > methods {
			t.Fatalf("openapi.yaml: the operationId %s has no method", ids[len(ids)-1])
		}
	}
	if len(ids) != methods {
		t.Fatalf("openapi.yaml has %d methods and %d operationIds", methods, len(ids))
	}
	return ids
}

// graphqlOperations returns the fields of the root types.
func graphqlOperations(t *testing.T) []string {
	t.Helper()
	text := graphqlText.ReplaceAllString(readSource(t, "../../transport/graphql/schema.graphql"), "")
	var names []string
	for _, root := range graphqlRoot.FindAllStringSubmatch(text, -1) {
		for _, f := range graphqlField.FindAllStringSubmatch(graphqlArgs.ReplaceAllString(root[2], ""), -1) {
			names = append(names, root[1]+"."+f[1])
		}
	}
	return names
}

// grpcOperations returns the methods of every service, as "Service.Method".
func grpcOperations(t *testing.T) []string {
	t.Helper()
	const dir = "../../transport/grpc/proto/chabi/v1"
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range files {
		if !strings.HasSuffix(f.Name(), ".proto") {
			continue
		}
		service := ""
		for _, m := range protoName.FindAllStringSubmatch(protoComment.ReplaceAllString(readSource(t, dir+"/"+f.Name()), ""), -1) {
			if m[1] == "service" {
				service = m[2]
				continue
			}
			names = append(names, service+"."+m[2])
		}
	}
	return names
}

// TestTransportsOfferTheSameOperations fails when an operation is missing from a
// transport, and when a transport has one that the table does not know.
func TestTransportsOfferTheSameOperations(t *testing.T) {
	for _, transport := range []struct {
		name string
		has  []string
		of   func(operation) string
	}{
		{"REST (api/openapi.yaml)", restOperations(t), func(o operation) string { return o.rest }},
		{"GraphQL (transport/graphql/schema.graphql)", graphqlOperations(t), func(o operation) string { return o.graphql }},
		{"gRPC (transport/grpc/proto)", grpcOperations(t), func(o operation) string { return o.grpc }},
	} {
		known := map[string]bool{}
		for _, o := range operations {
			name := transport.of(o)
			if name == "" {
				if o.why == "" {
					t.Errorf("the row %s has no name for %s and no reason", o, transport.name)
				}
				continue
			}
			if !known[name] && !slices.Contains(transport.has, name) {
				t.Errorf("%s does not have %s, which the table lists: %s", transport.name, name, o)
			}
			known[name] = true
		}
		for _, name := range transport.has {
			if !known[name] {
				t.Errorf("%s has %s, which is in no row: add it to the other transports and to the table", transport.name, name)
			}
		}
	}
}

func (o operation) String() string {
	return fmt.Sprintf("{%q %q %q}", o.rest, o.graphql, o.grpc)
}

// TestEveryRPCIsImplemented calls every RPC of the proto files on a real server.
// The generated code answers Unimplemented for one that Chabi does not implement,
// or whose service is not registered, and the compiler does not notice. The
// requests are empty and have the root key, so that nothing stops them earlier.
func TestEveryRPCIsImplemented(t *testing.T) {
	p := startProcess(t, nil)
	conn, err := grpc.NewClient(p.GRPCAddr, grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithNoProxy())
	if err != nil {
		t.Fatal("cannot dial the gRPC address")
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(metadata.AppendToOutgoingContext(context.Background(), "authorization", "Bearer "+p.AdminKey), time.Minute)
	defer cancel()
	call := func(name string) codes.Code {
		method := "/chabi.v1." + strings.Replace(name, ".", "/", 1)
		// Any message without members is an empty request.
		return status.Code(conn.Invoke(ctx, method, &healthpb.HealthCheckRequest{}, &healthpb.HealthCheckRequest{}))
	}
	if got := call("InvitationService.NoSuchMethod"); got != codes.Unimplemented {
		t.Fatalf("an RPC that does not exist answers %s, want Unimplemented", got)
	}
	for _, name := range grpcOperations(t) {
		if got := call(name); got == codes.Unimplemented || got == codes.Unavailable || got == codes.DeadlineExceeded {
			t.Errorf("%s answers %s", name, got)
		}
	}
}
