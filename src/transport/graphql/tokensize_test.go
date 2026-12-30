package graphqlapi_test

import (
	"fmt"
	"strings"
	"testing"
)

func TestTokenTooLarge(t *testing.T) {
	h := newHarness(t, nil)
	tid, client := h.tenant("acme")
	uid, _, refresh := h.user(client, "ada@example.com")

	names := make([]string, 200)
	for i := range names {
		names[i] = fmt.Sprintf("huge%03d:%s", i, strings.Repeat("x", 90))
		h.ok(h.gql(adminKey, `mutation($t: ID!, $n: String!) { createPermission(tenantId: $t, name: $n) { id } }`, M{"t": tid, "n": names[i]}))
	}
	role := h.ok(h.gql(adminKey, `mutation($t: ID!, $p: [String!]!) { createRole(tenantId: $t, name: "huge", permissions: $p) { id } }`,
		M{"t": tid, "p": names})).str("createRole.id")
	h.ok(h.gql(adminKey, `mutation($t: ID!, $u: ID!, $r: ID!) { assignRole(tenantId: $t, userId: $u, roleId: $r) }`, M{"t": tid, "u": uid, "r": role}))

	h.fails(h.gql(client, `mutation($rt: String!) { refresh(refreshToken: $rt) { accessToken } }`, M{"rt": refresh}), "token_too_large")
	// The token grant hides why a grant is unusable, but not this.
	h.fails(h.gql(client, machineToken, M{"in": M{"grantType": "REFRESH_TOKEN", "refreshToken": refresh}}), "token_too_large")
	if status := h.restLogin(client, "ada@example.com", password); status != 422 {
		t.Fatalf("REST login: %d", status)
	}
}
