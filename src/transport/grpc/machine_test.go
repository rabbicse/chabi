package grpcapi_test

import (
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"

	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

// jwtClaims reads the payload of a token without checking it.
func jwtClaims(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %q", token)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	var c map[string]any
	if err == nil {
		err = json.Unmarshal(raw, &c)
	}
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// stringsOf is a JSON array of strings as a slice; nil when v is not one.
func stringsOf(v any) []string {
	list, _ := v.([]any)
	var out []string
	for _, e := range list {
		s, _ := e.(string)
		out = append(out, s)
	}
	return out
}

func TestMachineScopes(t *testing.T) {
	h := newHarness(t, nil)
	tid, backend := h.tenant("acme")
	for _, p := range []string{"ledger:read", "ledger:write", "users:delete"} {
		must(h.roles.CreatePermission(h.root(), &chabipb.CreatePermissionRequest{TenantId: tid, Name: p}))(t)
	}
	roleID := must(h.roles.CreateRole(h.root(), &chabipb.CreateRoleRequest{TenantId: tid, Name: "ledger-writer",
		Permissions: []string{"ledger:write", "ledger:read"}}))(t).GetRole().GetId()
	newApp := func(name, typ string, redirects ...string) (string, client) {
		t.Helper()
		r := must(h.apps.CreateApplication(h.root(), &chabipb.CreateApplicationRequest{TenantId: tid, Name: name, Type: typ, RedirectUris: redirects}))(t)
		return r.GetApplication().GetId(), client{r.GetApplication().GetClientId(), r.GetClientSecret()}
	}
	app, job := newApp("ledger-job", "")
	assign := func(appID, role string) error {
		_, err := h.apps.AssignApplicationRole(h.root(), &chabipb.AssignApplicationRoleRequest{TenantId: tid, ApplicationId: appID, RoleId: role})
		return err
	}
	unassign := func(appID, role string) error {
		_, err := h.apps.UnassignApplicationRole(h.root(), &chabipb.UnassignApplicationRoleRequest{TenantId: tid, ApplicationId: appID, RoleId: role})
		return err
	}
	grant := func(scope string) (*chabipb.TokenResponse, error) {
		return h.oauth.Token(h.basic(job), &chabipb.TokenRequest{GrantType: "client_credentials", Scope: scope})
	}
	both := []string{"ledger:read", "ledger:write"}

	// Without a role there is nothing to grant.
	if r := must(grant(""))(t); r.GetScope() != "" {
		t.Fatalf("an application without roles was granted a scope: %v", r)
	}

	for range 2 { // idempotent
		if err := assign(app, roleID); err != nil {
			t.Fatal(err)
		}
	}
	roles := must(h.apps.ListApplicationRoles(h.root(), &chabipb.ListApplicationRolesRequest{TenantId: tid, ApplicationId: app}))(t).GetRoles()
	if len(roles) != 1 || roles[0].GetId() != roleID || roles[0].GetName() != "ledger-writer" {
		t.Fatalf("application roles: %v", roles)
	}
	eff := must(h.apps.ListApplicationEffectivePermissions(h.root(), &chabipb.ListApplicationEffectivePermissionsRequest{TenantId: tid, ApplicationId: app}))(t).GetPermissions()
	if len(eff) != 2 || eff[0].GetPermission() != "ledger:read" || eff[1].GetPermission() != "ledger:write" ||
		len(eff[0].GetRoles()) != 1 || eff[0].GetRoles()[0].GetId() != roleID ||
		len(eff[1].GetRoles()) != 1 || eff[1].GetRoles()[0].GetName() != "ledger-writer" {
		t.Fatalf("effective permissions: %v", eff)
	}

	full := must(grant(""))(t)
	token := full.GetTokens().GetAccessToken()
	c := jwtClaims(t, token)
	if full.GetScope() != "ledger:read ledger:write" || full.GetTokens().GetRefreshToken() != "" ||
		c["scope"] != "ledger:read ledger:write" || !slices.Equal(stringsOf(c["permissions"]), both) ||
		!slices.Equal(stringsOf(c["roles"]), []string{"ledger-writer"}) {
		t.Fatalf("full token: %v, claims %v", full, c)
	}

	narrowed := must(grant("ledger:read"))(t)
	c = jwtClaims(t, narrowed.GetTokens().GetAccessToken())
	if _, ok := c["roles"]; ok || narrowed.GetScope() != "ledger:read" || c["scope"] != "ledger:read" ||
		!slices.Equal(stringsOf(c["permissions"]), []string{"ledger:read"}) {
		t.Fatalf("narrowed token: %v, claims %v", narrowed, c)
	}
	_, err := grant("users:delete")
	expect(t, err, codes.InvalidArgument, "invalid_scope")

	// The other grants do not read scope.
	_, userTok := h.user(job, "ada@example.com")
	r := must(h.oauth.Token(h.basic(job), &chabipb.TokenRequest{GrantType: "refresh_token",
		RefreshToken: userTok.GetRefreshToken(), Scope: "users:delete"}))(t)
	if r.GetScope() != "" {
		t.Fatalf("refresh with a scope: %v", r)
	}

	// Refusals.
	spa, _ := newApp("spa", "public", "https://spa.test/cb")
	expect(t, assign(spa, roleID), codes.InvalidArgument, "not_confidential")
	expect(t, assign(app, h.adminRole(tid)), codes.PermissionDenied, "reserved")
	expect(t, assign(app, "unknown"), codes.NotFound, "not_found")
	expect(t, assign("unknown", roleID), codes.NotFound, "not_found")
	expect(t, unassign("unknown", roleID), codes.NotFound, "not_found")
	_, err = h.apps.ListApplicationRoles(h.root(), &chabipb.ListApplicationRolesRequest{TenantId: tid, ApplicationId: "unknown"})
	expect(t, err, codes.NotFound, "not_found")
	_, err = h.apps.ListApplicationEffectivePermissions(h.root(), &chabipb.ListApplicationEffectivePermissionsRequest{TenantId: tid, ApplicationId: "unknown"})
	expect(t, err, codes.NotFound, "not_found")

	// Introspection, by another application of the tenant.
	introspect := func(token string) *chabipb.IntrospectResponse {
		t.Helper()
		r := must(h.auth.Introspect(h.basic(backend), &chabipb.IntrospectRequest{Token: token}))(t)
		if !r.GetActive() {
			t.Fatalf("introspection: %v", r)
		}
		return r
	}
	in := introspect(token)
	if in.GetScope() != "ledger:read ledger:write" || !slices.Equal(in.GetPermissions(), both) ||
		!slices.Equal(in.GetRoles(), []string{"ledger-writer"}) {
		t.Fatalf("introspection: %v", in)
	}
	_, bob := h.user(backend, "bob@example.com")
	if in := introspect(bob.GetAccessToken()); in.GetScope() != "" {
		t.Fatalf("a user token has a scope: %v", in)
	}

	if err := unassign(app, roleID); err != nil {
		t.Fatal(err)
	}
	expect(t, unassign(app, roleID), codes.NotFound, "not_found")
	in = introspect(token)
	if in.GetScope() != "" || len(in.GetPermissions()) != 0 || len(in.GetRoles()) != 0 {
		t.Fatalf("authority is still reported: %v", in)
	}
}
