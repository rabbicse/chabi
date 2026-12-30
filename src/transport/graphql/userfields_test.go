package graphqlapi_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const (
	userFieldFields = `id tenantId name label type options maxLength edit visibleToUser requiredAtSignUp createdAt updatedAt etag`

	createUserField = `mutation($t: ID!, $n: String!, $l: String!, $ty: String!, $o: [String!], $max: Int, $e: String, $v: Boolean, $r: Boolean, $k: String) {
		createUserField(tenantId: $t, name: $n, label: $l, type: $ty, options: $o, maxLength: $max, edit: $e, visibleToUser: $v,
			requiredAtSignUp: $r, idempotencyKey: $k) { ` + userFieldFields + ` } }`
	listUserFields  = `query($t: ID!) { userFields(tenantId: $t) { ` + userFieldFields + ` } }`
	getUserField    = `query($t: ID!, $f: ID!) { userField(tenantId: $t, id: $f) { ` + userFieldFields + ` } }`
	updateUserField = `mutation($t: ID!, $f: ID!, $l: String, $o: [String!], $max: Int, $e: String, $v: Boolean, $r: Boolean, $m: String) {
		updateUserField(tenantId: $t, id: $f, label: $l, options: $o, maxLength: $max, edit: $e, visibleToUser: $v,
			requiredAtSignUp: $r, ifMatch: $m) { ` + userFieldFields + ` } }`
	deleteUserField = `mutation($t: ID!, $f: ID!) { deleteUserField(tenantId: $t, id: $f) }`
	signUpFields    = `query($c: String, $s: String) { signUpFields(clientId: $c, clientSecret: $s) { name label type options maxLength requiredAtSignUp } }`
)

// userField declares a field as root and returns its ID.
func (h *harness) userField(tenantID, name, typ, edit string, visible bool) string {
	h.t.Helper()
	h.env.Clock.Advance(time.Second) // the list is by age
	return h.ok(h.gql(adminKey, createUserField, M{"t": tenantID, "n": name, "l": name, "ty": typ, "e": edit, "v": visible})).str("createUserField.id")
}

// setFields stores values of a user, by the ID of the field.
func (h *harness) setFields(tenantID, userID string, values map[string]json.RawMessage) {
	h.t.Helper()
	ctx := context.Background()
	u, err := h.env.Store.GetUser(ctx, tenantID, userID)
	if err != nil {
		h.t.Fatal(err)
	}
	u.Fields = values
	if err := h.env.Store.UpdateUser(ctx, u, u.UpdatedAt); err != nil {
		h.t.Fatal(err)
	}
}

func TestGraphQLUserFields(t *testing.T) {
	h := newHarness(t, nil)
	tid, client := h.tenant("acme")
	uid, access, _ := h.user(client, "ada@example.com")
	adminID, admin, _ := h.user(client, "admin@example.com")
	h.makeAdmin(tid, adminID)
	as := func(token, q string, kv M) result {
		t.Helper()
		v := M{"t": tid}
		for k, x := range kv {
			v[k] = x
		}
		return h.gql(token, q, v)
	}
	invalid := func(r result, key string) {
		t.Helper()
		if h.fails(r, "validation_failed"); r.Errors[0].Extensions.Details[key] == "" {
			t.Fatalf("no detail for %s: %s", key, r.Raw)
		}
	}

	if r := h.ok(as(admin, listUserFields, nil)); r.size("userFields") != 0 {
		t.Fatalf("no fields yet: %s", r.Raw)
	}
	// The defaults, and every property set.
	plain := h.ok(as(admin, createUserField, M{"n": "badge", "l": " Badge number ", "ty": "integer"}))
	const c = "createUserField."
	if plain.str(c+"tenantId") != tid || plain.str(c+"name") != "badge" || plain.str(c+"label") != "Badge number" || plain.str(c+"type") != "integer" ||
		plain.size(c+"options") != 0 || plain.num(c+"maxLength") != 0 || plain.str(c+"edit") != "admin" || plain.at(c+"visibleToUser") != false ||
		plain.at(c+"requiredAtSignUp") != false || plain.str(c+"createdAt") == "" || plain.str(c+"updatedAt") == "" {
		t.Fatalf("defaults: %s", plain.Raw)
	}
	h.env.Clock.Advance(time.Second)
	team := M{"n": "team", "l": "Team", "ty": "string", "o": []string{"red", "blue"}, "max": 10, "e": "user", "r": true, "k": "key-1"}
	made := h.ok(as(admin, createUserField, team))
	fid := made.str(c + "id")
	if stringList(made, c+"options")[1] != "blue" || made.num(c+"maxLength") != 10 || made.str(c+"edit") != "user" ||
		made.at(c+"visibleToUser") != true || made.at(c+"requiredAtSignUp") != true {
		t.Fatalf("every property: %s", made.Raw)
	}
	// A retry with its key makes no second field; the key is for one request.
	if r := h.ok(as(admin, createUserField, team)); r.str(c+"id") != fid {
		t.Fatalf("not replayed: %s", r.Raw)
	}
	h.fails(as(admin, createUserField, M{"n": "other", "l": "Other", "ty": "string", "k": "key-1"}), "idempotency_key_reused")
	h.fails(as(admin, createUserField, M{"n": "team", "l": "Again", "ty": "string"}), "name_taken")
	invalid(as(admin, createUserField, M{"n": "Not a name", "l": "x", "ty": "string"}), "name")
	invalid(as(admin, createUserField, M{"n": "x", "l": "x", "ty": "date"}), "type")
	invalid(as(admin, createUserField, M{"n": "x", "l": "x", "ty": "boolean", "r": true}), "required_at_sign_up")

	// The list, oldest first, and the single read show what the create did.
	list, one := h.ok(as(admin, listUserFields, nil)), h.ok(as(admin, getUserField, M{"f": fid}))
	if list.size("userFields") != 2 || list.str("userFields.0.name") != "badge" {
		t.Fatalf("list: %s", list.Raw)
	}
	for _, f := range strings.Fields(userFieldFields) {
		want, _ := json.Marshal(made.at(c + f))
		for path, r := range map[string]result{"userFields.1.": list, "userField.": one} {
			if got, _ := json.Marshal(r.at(path + f)); string(got) != string(want) {
				t.Errorf("%s%s is %s, not %s", path, f, got, want)
			}
		}
	}

	// An argument left out or null keeps its value; an empty list clears.
	const u = "updateUserField."
	tag := made.str(c + "etag")
	next := h.ok(as(admin, updateUserField, M{"f": fid, "l": "Squad", "o": nil, "m": tag}))
	if next.str(u+"label") != "Squad" || next.size(u+"options") != 2 || next.str(u+"edit") != "user" || next.str(u+"etag") == tag {
		t.Fatalf("new label: %s", next.Raw)
	}
	h.fails(as(admin, updateUserField, M{"f": fid, "l": "Late", "m": tag}), "precondition_failed")
	invalid(as(admin, updateUserField, M{"f": fid, "l": "Late", "m": ""}), "if_match")
	invalid(as(admin, updateUserField, M{"f": fid, "v": false}), "visible_to_user")
	invalid(as(admin, updateUserField, M{"f": fid, "max": 501}), "max_length")
	r := h.ok(as(admin, updateUserField, M{"f": fid, "o": []string{}, "max": 20, "e": "admin", "v": false, "r": false}))
	if r.size(u+"options") != 0 || r.num(u+"maxLength") != 20 || r.str(u+"edit") != "admin" || r.at(u+"visibleToUser") != false ||
		r.at(u+"requiredAtSignUp") != false || r.str(u+"label") != "Squad" {
		t.Fatalf("every property: %s", r.Raw)
	}
	// The name and the type are for a create only.
	for _, arg := range []string{`name: "x"`, `type: "integer"`} {
		r := as(admin, `mutation($t: ID!, $f: ID!) { updateUserField(tenantId: $t, id: $f, `+arg+`) { id } }`, M{"f": fid})
		if len(r.Errors) == 0 || r.Errors[0].Extensions.Code != "invalid_query" || r.Data != nil {
			t.Fatalf("%s: got %s, want invalid_query", arg, r.Raw)
		}
	}

	// Neither a user without the role nor another tenant's administrator gets
	// at a declaration, and the attempts change nothing.
	otherTenant, otherClient := h.tenant("beta")
	otherID, other, _ := h.user(otherClient, "admin@example.com")
	h.makeAdmin(otherTenant, otherID)
	before := h.ok(as(admin, listUserFields, nil)).Raw
	for _, q := range []struct {
		query string
		vars  M
	}{
		{createUserField, M{"n": "evil", "l": "Evil", "ty": "string"}}, {listUserFields, nil}, {getUserField, M{"f": fid}},
		{updateUserField, M{"f": fid, "l": "Evil"}}, {deleteUserField, M{"f": fid}},
	} {
		h.fails(as(access, q.query, q.vars), "forbidden")
		h.fails(as(other, q.query, q.vars), "forbidden")
		h.fails(as("", q.query, q.vars), "unauthenticated")
		if q.vars["f"] != nil {
			h.fails(h.gql(other, q.query, M{"t": otherTenant, "f": fid}), "not_found")
		}
	}
	if after := h.ok(as(admin, listUserFields, nil)); after.Raw != before {
		t.Fatalf("a refused call changed the fields:\nbefore %s\nafter  %s", before, after.Raw)
	}

	// A value is gone with its declaration.
	h.setFields(tid, uid, map[string]json.RawMessage{fid: json.RawMessage(`"red"`)})
	const user = `query($t: ID!, $u: ID!) { user(tenantId: $t, id: $u) { fields } }`
	if r := h.ok(as(admin, user, M{"u": uid})); r.at("user.fields.team") != "red" {
		t.Fatalf("the value: %s", r.Raw)
	}
	if r := h.ok(as(admin, deleteUserField, M{"f": fid})); r.at("deleteUserField") != true {
		t.Fatalf("delete: %s", r.Raw)
	}
	for _, q := range []string{getUserField, updateUserField, deleteUserField} {
		h.fails(as(admin, q, M{"f": fid}), "not_found")
	}
	if r := h.ok(as(admin, user, M{"u": uid})); !strings.Contains(r.Raw, `"fields":{}`) {
		t.Fatalf("after the delete: %s", r.Raw)
	}
}

// The sign-up list is for an application as sign-in is, and shows only what a
// form needs, of the fields that users fill in themselves.
func TestGraphQLSignUpFields(t *testing.T) {
	h := newHarness(t, nil)
	tid, client := h.tenant("acme")
	spa := h.publicApp(tid)
	if r := h.ok(h.gql(client, signUpFields, nil)); r.size("signUpFields") != 0 {
		t.Fatalf("no fields yet: %s", r.Raw)
	}
	h.ok(h.gql(adminKey, createUserField, M{"t": tid, "n": "team", "l": "Team", "ty": "string", "o": []string{"red", "blue"}, "max": 10, "e": "user", "r": true}))
	h.userField(tid, "badge", "integer", "user", true)
	h.userField(tid, "level", "string", "admin", true)
	h.userField(tid, "rating", "string", "admin", false)

	const origin = "https://app.example.com"
	id, secret, _ := strings.Cut(client, ":")
	for who, r := range map[string]result{
		"HTTP Basic":           h.gql(client, signUpFields, nil),
		"arguments":            h.gql("", signUpFields, M{"c": id, "s": secret}),
		"a public application": h.gql("", signUpFields, M{"c": spa}, "Origin", origin),
	} {
		const f = "signUpFields.0."
		if h.ok(r).size("signUpFields") != 2 || r.str(f+"name") != "team" || r.str(f+"label") != "Team" || r.str(f+"type") != "string" ||
			strings.Join(stringList(r, f+"options"), " ") != "red blue" || r.num(f+"maxLength") != 10 || r.at(f+"requiredAtSignUp") != true ||
			r.str("signUpFields.1.name") != "badge" || r.size("signUpFields.1.options") != 0 || r.num("signUpFields.1.maxLength") != 0 ||
			r.at("signUpFields.1.requiredAtSignUp") != false {
			t.Errorf("%s: %s", who, r.Raw)
		}
	}
	h.fails(h.gql("", signUpFields, M{"c": spa}, "Origin", "https://evil.example"), "origin_not_allowed")
	h.fails(h.gql("", signUpFields, M{"c": id}), "invalid_client")
	h.fails(h.gql("", signUpFields, nil), "invalid_client")
	// Anyone can read the list, so it does not say who else can edit or see a field.
	for _, f := range []string{"id", "tenantId", "edit", "visibleToUser", "etag"} {
		if r := h.gql(client, `{ signUpFields { `+f+` } }`, nil); len(r.Errors) == 0 || r.Errors[0].Extensions.Code != "invalid_query" {
			t.Errorf("signUpFields has %s: %s", f, r.Raw)
		}
	}
}

// The scalar gives a stored value as it is: an integer with all its digits, and
// text that a client decodes to the same text.
func TestGraphQLFieldsAreAnsweredAsStored(t *testing.T) {
	h := newHarness(t, nil)
	tid, client := h.tenant("acme")
	uid, access, _ := h.user(client, "ada@example.com")
	if r := h.ok(h.gql(access, `{ me { fields user { fields } } }`, nil)); strings.Count(r.Raw, `"fields":{}`) != 2 {
		t.Fatalf("a user without values: %s", r.Raw)
	}
	const text = "R&D <b> \"\\u003c\" \u2028\tž"
	quoted, _ := json.Marshal(text)
	h.setFields(tid, uid, map[string]json.RawMessage{
		h.userField(tid, "badge", "integer", "admin", true):  json.RawMessage(`9007199254740991`),
		h.userField(tid, "floor", "integer", "admin", true):  json.RawMessage(`-9007199254740991`),
		h.userField(tid, "remote", "boolean", "admin", true): json.RawMessage(`false`),
		h.userField(tid, "team", "string", "admin", true):    quoted,
		h.userField(tid, "nothing", "string", "admin", true): json.RawMessage(`""`),
		"an ID without a declaration":                        json.RawMessage(`"orphan"`),
	})
	h.userField(tid, "without_value", "string", "admin", true)

	for path, r := range map[string]result{
		"me.fields":      h.gql(access, `{ me { fields } }`, nil),
		"me.user.fields": h.gql(access, `{ me { user { fields } } }`, nil),
		"user.fields":    h.gql(adminKey, `query($t: ID!, $u: ID!) { user(tenantId: $t, id: $u) { fields } }`, M{"t": tid, "u": uid}),
	} {
		h.ok(r)
		for _, want := range []string{`"badge":9007199254740991,`, `"floor":-9007199254740991,`, `"remote":false,`, `"nothing":""`} {
			if !strings.Contains(r.Raw, want) {
				t.Errorf("%s: no %s in %s", path, want, r.Raw)
			}
		}
		if values, _ := r.at(path).(M); len(values) != 5 || values["team"] != text {
			t.Errorf("%s: %q", path, values)
		}
	}
}
