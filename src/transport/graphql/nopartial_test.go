package graphqlapi_test

import "testing"

// A list or an object for a single value, and a null for a value that cannot
// be one, pass the engine's validation. Such a request is refused all the
// same, and no part of it runs.
func TestRefusedRequestRunsNothing(t *testing.T) {
	h := newHarness(t, func(s *setup) { s.GraphQL.Introspection = true })
	tid, client := h.tenant("refused")
	_, access, _ := h.user(client, "ada@example.com")

	const good = `good: createTenant(slug: "made", name: "made") { id } `
	const bad = `bad: createTenant(slug: "other", name: ["x"]) { id }`
	mutations := map[string]struct {
		doc  string
		vars M
	}{
		"list in @include":           {doc: `mutation { logout @include(if: ["x"]) }`},
		"object in @skip":            {doc: `mutation { logout @skip(if: {a: 1}) }`},
		"list in a default":          {doc: `mutation($b: Boolean = ["x"]) { logout @include(if: $b) }`},
		"null over a default":        {doc: `mutation($b: Boolean = true) { logout @include(if: $b) }`, vars: M{"b": nil}},
		"second field":               {doc: `mutation { ` + good + bad + ` }`},
		"first field":                {doc: `mutation { ` + bad + ` ` + good + ` }`},
		"object for a string":        {doc: `mutation { ` + good + `bad: createTenant(slug: {a: "b"}, name: "n") { id } }`},
		"string default":             {doc: `mutation($n: String = ["x"]) { ` + good + `bad: createTenant(slug: "other", name: $n) { id } }`},
		"null for a string":          {doc: `mutation($n: String = "n") { ` + good + `bad: createTenant(slug: "other", name: $n) { id } }`, vars: M{"n": nil}},
		"list in a list":             {doc: `mutation($t: ID!) { ` + good + `createRole(tenantId: $t, name: "r", permissions: [["a"]]) { id } }`, vars: M{"t": tid}},
		"list for an ID":             {doc: `mutation($t: ID!) { ` + good + `createRole(tenantId: [$t], name: "r") { id } }`, vars: M{"t": tid}},
		"input object field":         {doc: `mutation { ` + good + `token(input: {grantType: CLIENT_CREDENTIALS, scope: ["a"]}) { scope } }`},
		"input object default":       {doc: `mutation($i: TokenInput = {grantType: CLIENT_CREDENTIALS, scope: {a: 1}}) { ` + good + `token(input: $i) { scope } }`},
		"subfield directive":         {doc: `mutation { good: createTenant(slug: "made", name: "made") { id @include(if: ["x"]) } }`},
		"fragment":                   {doc: `mutation { ...F } fragment F on Mutation { ` + good + bad + ` }`},
		"inline fragment":            {doc: `mutation { ` + good + `... on Mutation { ` + bad + ` } }`},
		"the operation named":        {doc: `mutation M { ` + good + bad + ` }`},
		"list in a spread directive": {doc: `mutation { ` + good + `...F @include(if: [true]) } fragment F on Mutation { logout }`},
	}
	tenants := func() int {
		return h.ok(h.gql(adminKey, `{ tenants { total } }`, nil)).num("tenants.total")
	}
	before := tenants()
	refused := func(name string, r result) {
		t.Helper()
		if r.Status != 200 || len(r.Errors) == 0 || r.Data != nil {
			t.Errorf("%s: want a refusal without data, got %s", name, r.Raw)
		}
		for _, code := range r.codes() {
			if code != "invalid_query" {
				t.Errorf("%s: got %s", name, r.Raw)
			}
		}
	}
	for name, c := range mutations {
		auth := adminKey
		if name == "list in @include" || name == "object in @skip" || name == "list in a default" || name == "null over a default" {
			auth = access
		}
		refused(name, h.gql(auth, c.doc, c.vars))
		if n := tenants(); n != before {
			t.Fatalf("%s: a tenant was created", name)
		}
		roles := h.ok(h.gql(adminKey, `query($t: ID!) { roles(tenantId: $t) { items { name } } }`, M{"t": tid}))
		if got := len(roles.at("roles.items").([]any)); got != 1 {
			t.Fatalf("%s: a role was created: %s", name, roles.Raw)
		}
		h.ok(h.gql(access, `{ me { roles } }`, nil)) // still signed in
	}

	for name, doc := range map[string]string{
		"query, second field":   `{ tenants { total } bad: tenants(limit: [1]) { total } }`,
		"query, subfield":       `{ tenants { total @skip(if: ["x"]) } }`,
		"introspection, __type": `{ tenants { total } __type(name: ["x"]) { name } }`,
	} {
		refused(name, h.gql(adminKey, doc, nil))
	}

	// Valid requests run, once: a second run would find the slug taken.
	h.ok(h.gql(adminKey, `mutation($n: String = "made") { createTenant(slug: "made", name: $n) { id @include(if: true) } }`, nil))
	if n := tenants(); n != before+1 {
		t.Fatalf("tenants: %d, want %d", n, before+1)
	}
	// One value where a list belongs stays valid.
	h.ok(h.gql(adminKey, `mutation($t: ID!) { createApplication(tenantId: $t, input: {name: "one", redirectUris: "https://a.example/cb"}) { application { redirectUris } } }`, M{"t": tid}))
	h.ok(h.gql(adminKey, `mutation($t: ID!, $p: [String!]) { createApplication(tenantId: $t, input: {name: "two", redirectUris: $p}) { application { redirectUris } } }`, M{"t": tid, "p": "https://b.example/cb"}))
	// A skipped field stays skipped, and the rest runs.
	h.ok(h.gql(access, `mutation($b: Boolean = false) { logout @include(if: $b) }`, nil))
	h.ok(h.gql(access, `{ me { roles } }`, nil))
	h.ok(h.gql(access, `mutation { logout }`, nil))
	h.fails(h.gql(access, `{ me { roles } }`, nil), "invalid_token")
}
