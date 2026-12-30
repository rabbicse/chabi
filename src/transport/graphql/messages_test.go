package graphqlapi_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// Markers stand for a password, token or client secret the caller typed. They
// are valid as GraphQL names, so that they can be put anywhere.
const (
	typed       = "zq7hunter2"
	typedNumber = "918273645546"
)

// typedIn reports whether text repeats a piece of a marker.
func typedIn(text string) bool {
	text = strings.ToLower(text)
	return strings.Contains(text, "zq7h") || strings.Contains(text, "hunter") || strings.Contains(text, "91827") ||
		strings.Contains(text, `u007a`)
}

// No invalid_query answer and no log line has anything the caller typed.
func TestRefusalsRepeatNothingTheCallerTyped(t *testing.T) {
	for _, introspection := range []bool{true, false} {
		h := newHarness(t, func(s *setup) { s.GraphQL.Introspection = introspection })
		check := func(what string, r result) {
			t.Helper()
			// A list or an object for a single value is found only when the value
			// is read, after which the engine still runs what it can: other
			// errors and data can then follow the refusal.
			if len(r.Errors) == 0 || r.Errors[0].Extensions.Code != "invalid_query" || r.Errors[0].Extensions.RequestID == "" || r.Errors[0].Message == "" {
				t.Errorf("%s: not refused: %.300s", what, r.Raw)
				return
			}
			if typedIn(r.Raw) {
				t.Errorf("%s: the answer repeats the request: %.400s", what, r.Raw)
			}
			if typedIn(h.logs.String()) {
				t.Fatalf("%s: the log repeats the request", what)
			}
		}

		long := strings.Repeat(typed, 200)
		literals := map[string]string{
			"bare word":        typed,
			"number":           typedNumber,
			"float":            typedNumber + ".5",
			"list":             `["` + typed + `"]`,
			"nested list":      `[["` + typed + `"], [` + typed + `]]`,
			"object":           `{` + typed + `: "` + typed + `"}`,
			"nested object":    `{a: [{b: "` + typed + `"}]}`,
			"escaped":          `["\u007a\"` + typed + `\n` + typed + `"]`,
			"long":             `["` + long + `"]`,
			"multi-line":       `["""` + "\n" + typed + "\n" + typed + "\n" + `"""]`,
			"block string":     `{a: """` + typed + ` \""" ` + typed + `"""}`,
			"variable":         `$` + typed,
			"words after text": `["x\", found y.\nExpected type \"` + typed + `\""]`,
		}
		for kind, v := range literals {
			for where, field := range map[string]string{
				"String argument": `login(email: "a@b.c", password: ` + v + `) { mfaRequired }`,
				"Int argument":    `createTenant(name: "n", slug: "s", accessTokenTtlSeconds: ` + v + `) { id }`,
				"input":           `token(input: {grantType: ` + v + `}) { accessToken }`,
				"in a directive":  `logout @include(if: ` + v + `)`,
			} {
				check(kind+" as "+where, h.gql(adminKey, `mutation { `+field+` }`, nil))
			}
		}
		for what, v := range map[string]string{"a string": `"` + typed + `"`, "long": `"` + long + `"`, "block": `"""` + "\n" + typed + `"""`} {
			for where, field := range map[string]string{
				"Int":     `createTenant(name: "n", slug: "s", accessTokenTtlSeconds: ` + v + `) { id }`,
				"Boolean": `logout @skip(if: ` + v + `)`,
				"enum":    `token(input: {grantType: ` + v + `}) { accessToken }`,
				"input":   `token(input: ` + v + `) { accessToken }`,
			} {
				check(what+" as "+where, h.gql(adminKey, `mutation { `+field+` }`, nil))
			}
		}

		for name, doc := range map[string]string{
			"unknown field":            `{ ` + typed + ` }`,
			"unknown field, alias":     `{ ` + typed + `: ` + typed + ` }`,
			"unknown subfield":         `{ tenants { ` + typed + ` } }`,
			"leaf with a selection":    `{ tenants { ` + typed + `: total { x } } }`,
			"no selection":             `{ ` + typed + `: tenants }`,
			"unknown argument":         `{ tenants(` + typed + `: 1) { total } }`,
			"duplicate argument":       `{ tenants(` + typed + `: 1, ` + typed + `: 2) { total } }`,
			"unknown input field":      `mutation { token(input: {grantType: CLIENT_CREDENTIALS, ` + typed + `: "` + typed + `"}) { scope } }`,
			"duplicate input field":    `mutation { token(input: {` + typed + `: 1, ` + typed + `: 2}) { scope } }`,
			"conflicting aliases":      `{ ` + typed + `: tenants { total } ` + typed + `: __typename }`,
			"unused fragment":          `{ __typename } fragment ` + typed + ` on Query { __typename }`,
			"unknown fragment":         `{ ...` + typed + ` }`,
			"fragment cycle":           `{ ...` + typed + ` } fragment ` + typed + ` on Query { ...` + typed + ` }`,
			"two fragments":            `{ ...` + typed + ` } fragment ` + typed + ` on Query { __typename } fragment ` + typed + ` on Query { __typename }`,
			"fragment on unknown":      `{ ...a } fragment a on ` + typed + ` { x }`,
			"inline on unknown":        `{ ... on ` + typed + ` { x } }`,
			"unknown directive":        `{ __typename @` + typed + ` }`,
			"duplicate directive":      `{ __typename @` + typed + ` @` + typed + ` }`,
			"two operations, one name": `query ` + typed + ` { __typename } query ` + typed + ` { __typename }`,
			"two operations, no name":  `query ` + typed + ` { __typename } { __typename }`,
			"unused variable":          `query ` + typed + `($` + typed + `: Int) { __typename }`,
			"undefined variable":       `query ` + typed + ` { tenants(limit: $` + typed + `) { total } }`,
			"duplicate variable":       `query($` + typed + `: Int, $` + typed + `: Int) { tenants(limit: $` + typed + `) { total } }`,
			"variable in wrong place":  `query($` + typed + `: String) { tenants(limit: $` + typed + `) { total } }`,
			"unknown variable type":    `query($a: ` + typed + `) { tenants(limit: $a) { total } }`,
			"output variable type":     `query($` + typed + `: User) { tenants(limit: $` + typed + `) { total } }`,
			"wrong default":            `query($` + typed + `: Int = "` + typed + `") { tenants(limit: $` + typed + `) { total } }`,
			"wrong default in input":   `mutation($a: TokenInput = {grantType: ` + typed + `}) { token(input: $a) { scope } }`,
			"too deep":                 `{ __schema { types { ` + strings.Repeat(typed+`: ofType { `, 20) + `name` + strings.Repeat(` }`, 20) + ` } } }`,
			"too long":                 `{ ` + strings.Repeat(typed, 2000) + ` }`,
			"unterminated string":      `mutation { login(password: "` + typed,
			"unterminated block":       `mutation { login(password: """` + typed,
			"bad escape":               `mutation { login(password: "\q` + typed + `") }`,
			"two strings":              `mutation { login(password: "a" "` + typed + `") }`,
			"no argument name":         `mutation { login("` + typed + `") }`,
			"string as a field":        `{ "` + typed + `" }`,
			"word after the document":  `{ __typename } ` + typed,
			"string after it":          `{ __typename } "` + typed + `"`,
			"number then word":         `{ tenants(limit: 1` + typed + `) { total } }`,
			"half a number":            `{ tenants(limit: ` + typedNumber + `.` + typed + `) { total } }`,
			"a huge number":            `{ tenants(limit: 9e99999` + typedNumber + `) { total } }`,
			"a dot":                    `{ tenants(limit: .` + typedNumber + `) { total } }`,
			"missing brace":            `{ ` + typed + ` { ` + typed,
			"missing colon":            `mutation { login(password ` + typed + `) }`,
			"variable as a default":    `query($a: Int = $` + typed + `) { __typename }`,
		} {
			check(name, h.gql(adminKey, doc, nil))
		}

		values := map[string]any{
			"a string":             typed,
			"a long string":        long,
			"a multi-line string":  typed + "\n" + typed,
			"a forged message":     "x.\nExpected type \"" + typed + "\", found " + typed,
			"a number":             json.Number(typedNumber),
			"a list":               []any{typed},
			"a list of lists":      []any{[]any{typed, json.Number(typedNumber)}},
			"an object":            M{typed: typed},
			"an object of objects": M{"grantType": M{typed: []any{typed}}},
		}
		for _, typ := range []string{"Int", "Boolean", "Float", "GrantType", "TokenInput", "[Int!]", "[[GrantType!]!]!"} {
			for what, v := range values {
				// A number is a fine Float; the unused variable is refused anyway.
				check(what+" for a variable of "+typ, h.gql(adminKey,
					fmt.Sprintf(`query($%s: %s) { tenants(limit: $%s) { total } }`, typed, typ, typed), M{typed: v}))
			}
		}
		for what, v := range map[string]any{"a list": []any{typed}, "an object": M{typed: typed}} {
			check(what+" for a password", h.gql("", `mutation($p: String!) { login(email: "a@b.c", password: $p) { mfaRequired } }`, M{"p": v}))
		}
		check("a secret field of an input variable", h.gql("", `mutation($i: TokenInput!) { token(input: $i) { scope } }`,
			M{"i": M{"grantType": "CLIENT_CREDENTIALS", typed: typed, "clientSecret": []any{typed}}}))

		body, _ := json.Marshal(M{"operationName": typed, "query": `query A { __typename } query B { __typename }`})
		check("the operation's name", h.post("", "application/json", strings.NewReader(string(body))))
	}
}

// What is the schema's own stays in the message.
func TestRefusalsStillSayWhatIsWrong(t *testing.T) {
	on := newHarness(t, nil)
	off := newHarness(t, func(s *setup) { s.GraphQL.Introspection = false })
	for _, c := range []struct {
		doc   string
		vars  M
		want  string
		names string // suggested only with introspection on
	}{
		{doc: `{ tenants { totl } }`, want: `Unknown field on type "TenantConnection".`, names: ` Did you mean "total"?`},
		{doc: `{ tenants(limt: 1) { total } }`, want: `Unknown argument on field "Query.tenants".`, names: ` Did you mean "limit"?`},
		{doc: `mutation { login { mfaRequired } }`, want: `Field "login" argument "email" of type "String!" is required, but it was not provided.`},
		{doc: `mutation { login(email: "a", password: hunter2) { mfaRequired } }`, want: `String cannot represent the value given.`},
		{doc: `mutation { token(input: {grantType: CLIENT_CREDENTIAL}) { scope } }`, want: `The value does not exist in "GrantType" enum.`,
			names: ` Did you mean the enum value "CLIENT_CREDENTIALS"?`},
		{doc: `mutation { token(input: "x") { scope } }`, want: `Expected a value of type "TokenInput".`},
		{doc: `mutation { token(input: null) { scope } }`, want: `Expected a value of type "TokenInput!", found null.`},
		{doc: `mutation { token(input: {}) { scope } }`, want: `Field "TokenInput.grantType" of required type "GrantType!" was not provided.`},
		{doc: `{ tenants }`, want: `Field "tenants" of type "TenantConnection" must have a selection of subfields.`},
		{doc: `{ tenants { total { x } } }`, want: `Field "total" must not have a selection since type "Int!" has no subfields.`},
		{doc: `query($a: Int) { tenants(limit: $a) { total } }`, vars: M{"a": "x"}, want: `A variable has an invalid value. Expected type "Int".`},
		{doc: `mutation($i: TokenInput!) { token(input: $i) { scope } }`, vars: M{"i": M{"grantType": "x"}}, want: `A variable has an invalid value. Expected type "GrantType".`},
		{doc: `mutation($i: TokenInput!) { token(input: $i) { scope } }`, vars: M{"i": M{"grantType": "CLIENT_CREDENTIALS", "x": 1}},
			want: `A variable has a field that is not defined by type "TokenInput".`},
		{doc: `query($a: String) { tenants(limit: $a) { total } }`, want: `A variable of type "String" is used in a position expecting type "Int".`},
		{doc: `{ tenants(limit: $a) { total } }`, want: `A variable is used but not defined.`},
		{doc: `{ __typename @include }`, want: `Directive "@include" argument "if" of type "Boolean!" is required, but it was not provided.`},
		{doc: `{ __typename`, want: `syntax error: unexpected input, expecting Ident`},
		{doc: `{ __typename } x`, want: `syntax error: unexpected input, expecting "fragment"`},
		{doc: `{ ...a }`, want: `Unknown fragment.`},
		{doc: `query A { __typename } query B { __typename }`, want: `There is more than one operation in the document and no operationName was given.`},
	} {
		for h, want := range map[*harness]string{on: c.want + c.names, off: c.want} {
			r := h.gql(adminKey, c.doc, c.vars)
			if len(r.Errors) == 0 || r.Errors[0].Message != want {
				t.Errorf("%s: got %.300s, want %q", c.doc, r.Raw, want)
			}
		}
	}
	r := on.gql("", "{\n  nosuch }", nil)
	if !strings.Contains(r.Raw, `"locations":[{"line":2,"column":3}]`) {
		t.Errorf("the location is gone: %s", r.Raw)
	}
}
