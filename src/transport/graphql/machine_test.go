package graphqlapi_test

import (
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

const (
	assignAppRole   = `mutation($t: ID!, $a: ID!, $r: ID!) { assignApplicationRole(tenantId: $t, applicationId: $a, roleId: $r) }`
	unassignAppRole = `mutation($t: ID!, $a: ID!, $r: ID!) { unassignApplicationRole(tenantId: $t, applicationId: $a, roleId: $r) }`
	appRoles        = `query($t: ID!, $a: ID!) { applicationRoles(tenantId: $t, applicationId: $a) { id name } }`
	appPermissions  = `query($t: ID!, $a: ID!) { applicationEffectivePermissions(tenantId: $t, applicationId: $a) { permission roles { id name } } }`
	machineToken    = `mutation($in: TokenInput!) { token(input: $in) { accessToken scope refreshToken } }`
)

// jwtClaims reads the payload of a token without checking it.
func jwtClaims(t *testing.T, token string) M {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %q", token)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	var c M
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
	tid, client := h.tenant("acme")
	for _, p := range []string{"ledger:read", "ledger:write", "users:delete"} {
		h.ok(h.gql(adminKey, `mutation($t: ID!, $n: String!) { createPermission(tenantId: $t, name: $n) { id } }`, M{"t": tid, "n": p}))
	}
	roleID := h.ok(h.gql(adminKey, `mutation($t: ID!) { createRole(tenantId: $t, name: "ledger-writer", permissions: ["ledger:write", "ledger:read"]) { id } }`,
		M{"t": tid})).str("createRole.id")
	newApp := func(input string) (id, basic string) {
		t.Helper()
		r := h.ok(h.gql(adminKey, `mutation($t: ID!) { createApplication(tenantId: $t, input: `+input+`) { application { id clientId } clientSecret } }`, M{"t": tid}))
		secret, _ := r.at("createApplication.clientSecret").(string)
		return r.str("createApplication.application.id"), r.str("createApplication.application.clientId") + ":" + secret
	}
	app, basic := newApp(`{name: "ledger-job"}`)
	vars := M{"t": tid, "a": app, "r": roleID}
	grant := func(scope any) result {
		t.Helper()
		in := M{"grantType": "CLIENT_CREDENTIALS"}
		if scope != nil {
			in["scope"] = scope
		}
		return h.gql(basic, machineToken, M{"in": in})
	}
	both := []string{"ledger:read", "ledger:write"}

	// Without a role there is nothing to grant.
	if r := h.ok(grant(nil)); r.at("token.scope") != nil {
		t.Fatalf("an application without roles was granted a scope: %s", r.Raw)
	}

	for range 2 { // idempotent
		if r := h.ok(h.gql(adminKey, assignAppRole, vars)); r.at("assignApplicationRole") != true {
			t.Fatalf("assignApplicationRole: %s", r.Raw)
		}
	}
	roles := h.ok(h.gql(adminKey, appRoles, vars))
	if len(roles.at("applicationRoles").([]any)) != 1 || roles.str("applicationRoles.0.id") != roleID || roles.str("applicationRoles.0.name") != "ledger-writer" {
		t.Fatalf("application roles: %s", roles.Raw)
	}
	eff := h.ok(h.gql(adminKey, appPermissions, vars))
	if len(eff.at("applicationEffectivePermissions").([]any)) != 2 ||
		eff.str("applicationEffectivePermissions.0.permission") != "ledger:read" ||
		eff.str("applicationEffectivePermissions.1.permission") != "ledger:write" ||
		eff.str("applicationEffectivePermissions.0.roles.0.id") != roleID ||
		eff.str("applicationEffectivePermissions.1.roles.0.name") != "ledger-writer" {
		t.Fatalf("effective permissions: %s", eff.Raw)
	}

	full := h.ok(grant(nil))
	token := full.str("token.accessToken")
	c := jwtClaims(t, token)
	if full.str("token.scope") != "ledger:read ledger:write" || full.at("token.refreshToken") != nil ||
		c["scope"] != "ledger:read ledger:write" || !slices.Equal(stringsOf(c["permissions"]), both) ||
		!slices.Equal(stringsOf(c["roles"]), []string{"ledger-writer"}) {
		t.Fatalf("full token: %s, claims %v", full.Raw, c)
	}

	narrowed := h.ok(grant("ledger:read"))
	c = jwtClaims(t, narrowed.str("token.accessToken"))
	if _, ok := c["roles"]; ok || narrowed.str("token.scope") != "ledger:read" || c["scope"] != "ledger:read" ||
		!slices.Equal(stringsOf(c["permissions"]), []string{"ledger:read"}) {
		t.Fatalf("narrowed token: %s, claims %v", narrowed.Raw, c)
	}
	h.fails(grant("users:delete"), "invalid_scope")

	// The other grants do not read scope.
	_, _, refresh := h.user(basic, "ada@example.com")
	r := h.ok(h.gql(basic, machineToken, M{"in": M{"grantType": "REFRESH_TOKEN", "refreshToken": refresh, "scope": "users:delete"}}))
	if r.at("token.scope") != nil {
		t.Fatalf("refresh with a scope: %s", r.Raw)
	}

	// Refusals.
	spa, _ := newApp(`{name: "spa", type: "public", redirectUris: ["https://spa.test/cb"]}`)
	h.fails(h.gql(adminKey, assignAppRole, M{"t": tid, "a": spa, "r": roleID}), "not_confidential")
	h.fails(h.gql(adminKey, assignAppRole, M{"t": tid, "a": app, "r": h.adminRole(tid)}), "reserved")
	h.fails(h.gql(adminKey, assignAppRole, M{"t": tid, "a": app, "r": "unknown"}), "not_found")
	unknown := M{"t": tid, "a": "unknown", "r": roleID}
	for _, q := range []string{assignAppRole, unassignAppRole, appRoles, appPermissions} {
		h.fails(h.gql(adminKey, q, unknown), "not_found")
	}

	// Introspection, by another application of the tenant.
	introspect := func(token string) result {
		t.Helper()
		r := h.ok(h.gql(client, `query($token: String!) { introspectToken(token: $token) { active roles permissions scope } }`, M{"token": token}))
		if r.at("introspectToken.active") != true {
			t.Fatalf("introspection: %s", r.Raw)
		}
		return r
	}
	in := introspect(token)
	if in.str("introspectToken.scope") != "ledger:read ledger:write" ||
		!slices.Equal(stringsOf(in.at("introspectToken.permissions")), both) ||
		!slices.Equal(stringsOf(in.at("introspectToken.roles")), []string{"ledger-writer"}) {
		t.Fatalf("introspection: %s", in.Raw)
	}
	_, userAccess, _ := h.user(client, "bob@example.com")
	if in := introspect(userAccess); in.at("introspectToken.scope") != nil {
		t.Fatalf("a user token has a scope: %s", in.Raw)
	}

	if r := h.ok(h.gql(adminKey, unassignAppRole, vars)); r.at("unassignApplicationRole") != true {
		t.Fatalf("unassignApplicationRole: %s", r.Raw)
	}
	h.fails(h.gql(adminKey, unassignAppRole, vars), "not_found")
	in = introspect(token)
	if in.at("introspectToken.scope") != nil || len(stringsOf(in.at("introspectToken.permissions"))) != 0 || len(stringsOf(in.at("introspectToken.roles"))) != 0 {
		t.Fatalf("authority is still reported: %s", in.Raw)
	}
}
