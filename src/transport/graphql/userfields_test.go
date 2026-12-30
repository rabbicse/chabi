package graphqlapi_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/pake"
	"github.com/rabbicse/chabi/src/internal/pake/paketest"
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

// fieldsHarness is a tenant with an integer, a string and a boolean field that
// users fill in themselves, one that only administrators see, and ada.
func fieldsHarness(t *testing.T) (h *harness, tid, client, uid, access string) {
	t.Helper()
	h = newHarness(t, nil)
	tid, client = h.tenant("acme")
	uid, access, _ = h.user(client, "ada@example.com")
	h.userField(tid, "badge", "integer", "user", true)
	h.userField(tid, "team", "string", "user", true)
	h.userField(tid, "remote", "boolean", "user", true)
	h.userField(tid, "rating", "integer", "admin", false)
	return h, tid, client, uid, access
}

const (
	setMine   = `mutation($f: UserFields) { updateMe(fields: $f) { fields } }`
	setTheirs = `mutation($t: ID!, $u: ID!, $f: UserFields) { updateUser(tenantId: $t, id: $u, fields: $f) { fields } }`
)

// refusedOn wants a refusal that names one key and does not repeat the value.
func (h *harness) refusedOn(r result, key, value string) {
	h.t.Helper()
	h.fails(r, "validation_failed")
	if d := r.Errors[0].Extensions.Details; len(d) != 1 || d[key] == "" {
		h.t.Errorf("want one detail, for %s: %s", key, r.Raw)
	}
	if value != "" && strings.Contains(r.Raw, value) {
		h.t.Errorf("the refusal repeats the value: %s", r.Raw)
	}
}

func TestGraphQLFieldNumbers(t *testing.T) {
	h, tid, _, uid, _ := fieldsHarness(t)
	stored := func() string {
		t.Helper()
		return h.ok(h.gql(adminKey, `query($t: ID!, $u: ID!) { user(tenantId: $t, id: $u) { fields } }`, M{"t": tid, "u": uid})).Raw
	}
	for _, c := range []struct {
		sent, want string // want is "" when it is refused
	}{
		{"9007199254740991", "9007199254740991"}, {"-9007199254740991", "-9007199254740991"}, {"0", "0"}, {"-7", "-7"}, {"2147483648", "2147483648"},
		{"1.0", "1"}, {"-0.0", "0"}, {"1e3", "1000"}, {"9007199254740991.4", "9007199254740991"},
		{"9007199254740992", ""}, {"9007199254740993", ""}, {"-9007199254740992", ""}, {"9007199254740991.5", ""}, {"1.5", ""}, {"1e300", ""}, {"9223372036854775807", ""},
		{`"1204"`, ""}, {"true", ""}, {"[8812088120881]", ""}, {`{"n": 8812088120881}`, ""},
	} {
		literal := strings.Replace(c.sent, `"n"`, "n", 1)
		// A value inside a literal can be a variable too.
		inside := M{"t": tid, "u": uid, "n": json.RawMessage(c.sent)}
		kind := "Float"
		if json.Unmarshal([]byte(c.sent), new(float64)) != nil {
			kind = "UserFields"
			inside["n"] = M{"n": 8812088120881}
		}
		for how, r := range map[string]result{
			"literal":               h.gql(adminKey, `mutation($t: ID!, $u: ID!) { updateUser(tenantId: $t, id: $u, fields: {badge: `+literal+`}) { fields } }`, M{"t": tid, "u": uid}),
			"variable":              h.gql(adminKey, setTheirs, M{"t": tid, "u": uid, "f": M{"badge": json.RawMessage(c.sent)}}),
			"variable in a literal": h.gql(adminKey, `mutation($t: ID!, $u: ID!, $n: `+kind+`) { updateUser(tenantId: $t, id: $u, fields: {badge: $n}) { fields } }`, inside),
		} {
			if c.want == "" {
				h.refusedOn(r, "fields.badge", strings.Trim(c.sent, `"`))
				continue
			}
			if h.ok(r); !strings.Contains(r.Raw, `"badge":`+c.want+`}`) || !strings.Contains(stored(), `"badge":`+c.want+`}`) {
				t.Errorf("%s as a %s: got %s, stored %s", c.sent, how, r.Raw, stored())
			}
		}
	}
	before := stored()
	// The engine refuses a literal that no Go number can hold. Its text is a
	// value, so it is in neither the answer nor the log.
	const huge = "99999999999999999999"
	for _, literal := range []string{huge, huge + "e999"} {
		r := h.gql(adminKey, `mutation($t: ID!, $u: ID!) { updateUser(tenantId: $t, id: $u, fields: {badge: `+literal+`}) { fields } }`, M{"t": tid, "u": uid})
		if len(r.Errors) != 1 || r.Errors[0].Extensions.Code != "invalid_query" || strings.Contains(r.Raw, huge) {
			t.Errorf("%s: got %s, want invalid_query", literal, r.Raw)
		}
	}
	h.refusedOn(h.gql(adminKey, setTheirs, M{"t": tid, "u": uid, "f": M{"badge": json.RawMessage(huge)}}), "fields.badge", huge)
	if after := stored(); after != before {
		t.Errorf("a refused number changed the value: %s, before %s", after, before)
	}
	for _, s := range []string{huge, "9007199254740993", "8812088120881"} {
		if strings.Contains(h.logs.String(), s) {
			t.Errorf("the log has %s", s)
		}
	}
}

func TestGraphQLFieldsNullAndAbsent(t *testing.T) {
	h, tid, _, uid, access := fieldsHarness(t)
	mine := func(q string, v M) result { return h.gql(access, q, v) }
	theirs := func(q string, v M) result {
		q = strings.Replace(strings.Replace(q, "mutation(", "mutation($t: ID!, $u: ID!, ", 1), "mutation {", "mutation($t: ID!, $u: ID!) {", 1)
		v2 := M{"t": tid, "u": uid}
		for k, x := range v {
			v2[k] = x
		}
		return h.gql(adminKey, strings.Replace(q, "updateMe(", "updateUser(tenantId: $t, id: $u, ", 1), v2)
	}
	for field, do := range map[string]func(string, M) result{"updateMe": mine, "updateUser": theirs} {
		want := func(r result, badge, team any) {
			t.Helper()
			got, _ := h.ok(r).at(field + ".fields").(M)
			if got["badge"] != badge || got["team"] != team {
				t.Fatalf("%s: got %s, want badge %v and team %v", field, r.Raw, badge, team)
			}
		}
		const set = `mutation($f: UserFields) { updateMe(name: "Ada", fields: $f) { fields } }`
		want(do(set, M{"f": M{"badge": 1204, "team": "red"}}), 1204.0, "red")
		// Nothing changes.
		want(do(`mutation { updateMe(name: "Ada") { fields } }`, nil), 1204.0, "red")
		want(do(`mutation { updateMe(name: "Ada", fields: null) { fields } }`, nil), 1204.0, "red")
		want(do(`mutation { updateMe(name: "Ada", fields: {}) { fields } }`, nil), 1204.0, "red")
		want(do(set, nil), 1204.0, "red")
		want(do(set, M{"f": nil}), 1204.0, "red")
		// A null clears the one it names; "" is a value.
		want(do(`mutation { updateMe(name: "Ada", fields: {badge: null}) { fields } }`, nil), nil, "red")
		want(do(set, M{"f": M{"badge": 7, "team": nil}}), 7.0, nil)
		want(do(set, M{"f": M{"team": ""}}), 7.0, "")
		if r := h.ok(h.gql(access, `{ me { fields } }`, nil)); r.at("me.fields.badge") != 7.0 || r.at("me.fields.team") != "" {
			t.Fatalf("stored: %s", r.Raw)
		}
		// So does a variable that is not set, inside a literal: the engine gives null.
		want(do(`mutation($b: Int) { updateMe(name: "Ada", fields: {team: "red", badge: $b}) { fields } }`, nil), nil, "red")
		want(do(set, M{"f": M{"badge": 7, "team": ""}}), 7.0, "")
		// Only an object holds values.
		for _, f := range []any{"red", 5, []any{M{"team": "red"}}} {
			if r := do(set, M{"f": f}); len(r.Errors) != 1 || r.Errors[0].Extensions.Code != "invalid_query" || strings.Contains(r.Raw, "red") {
				t.Errorf("%s with fields %v: got %s, want invalid_query", field, f, r.Raw)
			}
		}
	}
	// updateMe needs a name or a value.
	if r := h.ok(h.gql(access, setMine, M{"f": M{"badge": 8}})); r.at("updateMe.fields.badge") != 8.0 {
		t.Fatalf("without a name: %s", r.Raw)
	}
	h.refusedOn(h.gql(access, `mutation { updateMe { id } }`, nil), "name", "")
	h.refusedOn(h.gql(access, `mutation { updateMe(name: null, fields: null) { id } }`, nil), "name", "")
	// The profile's tag guards the values too.
	tag := h.ok(h.gql(access, `{ me { etag } }`, nil)).str("me.etag")
	const guarded = `mutation($f: UserFields, $m: String) { updateMe(fields: $f, ifMatch: $m) { etag } }`
	next := h.ok(h.gql(access, guarded, M{"f": M{"badge": 9}, "m": tag})).str("updateMe.etag")
	h.fails(h.gql(access, guarded, M{"f": M{"badge": 10}, "m": tag}), "precondition_failed")
	if r := h.ok(h.gql(access, `{ me { etag fields } }`, nil)); r.str("me.etag") != next || r.at("me.fields.badge") != 9.0 {
		t.Fatalf("after a stale write: %s", r.Raw)
	}
}

// Every field that writes a user takes values, checks them, and names the field
// of a wrong one without its value. To a user, a field that only administrators
// edit is one that does not exist.
func TestGraphQLFieldValuesAreChecked(t *testing.T) {
	e := newOpaqueEnv(t, true, nil)
	tid, client := e.tenant, e.client
	uid, access, _ := e.user(client, "ada@example.com")
	e.ok(e.gql(adminKey, createUserField, M{"t": tid, "n": "team", "l": "Team", "ty": "string", "o": []string{"red", "blue"}, "e": "user", "r": true}))
	e.userField(tid, "badge", "integer", "user", true)
	e.userField(tid, "note", "string", "user", true)
	e.userField(tid, "rating", "integer", "admin", false)

	n := 0
	register := func(f M) result {
		n++
		return e.gql(client, `mutation($e: String!, $p: String!, $f: UserFields) { register(email: $e, password: $p, fields: $f) { fields } }`,
			M{"e": fmt.Sprintf("r%d@example.com", n), "p": password, "f": f})
	}
	start := func(f M) result {
		n++
		return e.gql(client, `mutation($e: String!, $r: String!, $f: UserFields) {
			startOpaqueRegister(email: $e, registrationRequest: $r, fields: $f) { registrationId registrationResponse expiresIn } }`,
			M{"e": fmt.Sprintf("o%d@example.com", n), "r": pake.EncodeText(paketest.RegistrationRequest()), "f": f})
	}
	create := func(f M) result {
		n++
		return e.gql(adminKey, `mutation($t: ID!, $e: String!, $p: String!, $f: UserFields) { createUser(tenantId: $t, email: $e, password: $p, fields: $f) { fields } }`,
			M{"t": tid, "e": fmt.Sprintf("c%d@example.com", n), "p": password, "f": f})
	}
	updateMe := func(f M) result { return e.gql(access, setMine, M{"f": f}) }
	updateUser := func(f M) result { return e.gql(adminKey, setTheirs, M{"t": tid, "u": uid, "f": f}) }

	for field, do := range map[string]func(M) result{"register": register, "startOpaqueRegister": start, "createUser": create, "updateMe": updateMe, "updateUser": updateUser} {
		r := e.ok(do(M{"team": "red", "badge": 1204}))
		if field == "startOpaqueRegister" {
			id, record := e.registered(field, r)
			field = "finishOpaqueRegister"
			r = e.ok(e.gql(client, `mutation($id: String!, $r: String!) { finishOpaqueRegister(registrationId: $id, record: $r) { fields } }`, M{"id": id, "r": record}))
		}
		if got, _ := r.at(field + ".fields").(M); len(got) != 2 || got["team"] != "red" || got["badge"] != 1204.0 {
			t.Errorf("%s: %s", field, r.Raw)
		}
		e.refusedOn(do(M{"team": "green-canary"}), "fields.team", "green-canary")
		e.refusedOn(do(M{"team": "red", "badge": "8812088120881"}), "fields.badge", "8812088120881")
		e.refusedOn(do(M{"team": "red", "nosuch": "x-canary"}), "fields.nosuch", "x-canary")
		e.refusedOn(do(M{"team": "red", "Not A Name": "x-canary"}), "fields", "Not A Name")
	}
	for name, do := range map[string]func(M) result{"register": register, "startOpaqueRegister": start, "updateMe": updateMe} {
		hidden, unknown := do(M{"team": "red", "rating": 5}), do(M{"team": "red", "nosuch": 5})
		e.refusedOn(hidden, "fields.rating", "")
		if h, u := hidden.Errors[0], unknown.Errors[0]; h.Message != u.Message || h.Extensions.Details["fields.rating"] != u.Extensions.Details["fields.nosuch"] {
			t.Errorf("%s tells a hidden field from none: %s and %s", name, hidden.Raw, unknown.Raw)
		}
	}
	// Required for those who sign themselves up only.
	e.refusedOn(register(nil), "fields.team", "")
	e.refusedOn(start(M{"badge": 1}), "fields.team", "")
	if r := e.ok(create(M{"rating": 5})); r.at("createUser.fields.rating") != 5.0 {
		t.Errorf("createUser: %s", r.Raw)
	}
	for _, s := range []string{"green-canary", "x-canary", "8812088120881"} {
		if strings.Contains(e.logs.String(), s) {
			t.Errorf("the log has %s", s)
		}
	}
	// A string that is not UTF-8 is refused, not repaired.
	r := e.gql(access, `mutation { updateMe(fields: {note: "re\xffd"}) { fields } }`, nil)
	e.refusedOn(r, "fields.note", "")
}

func TestGraphQLTokenFields(t *testing.T) {
	h, tid, client, uid, access := fieldsHarness(t)
	const (
		create = `mutation($t: ID!, $n: String!, $f: [String!]) { createApplication(tenantId: $t, input: {name: $n, tokenFields: $f}) { application { id tokenFields } } }`
		update = `mutation($t: ID!, $a: ID!, $f: [String!]) { updateApplication(tenantId: $t, id: $a, input: {tokenFields: $f}) { tokenFields etag } }`
		read   = `query($t: ID!, $a: ID!) { application(tenantId: $t, id: $a) { tokenFields etag } applications(tenantId: $t) { items { id tokenFields } } }`
	)
	made := h.ok(h.gql(adminKey, create, M{"t": tid, "n": "lists", "f": []string{"team", "badge"}}))
	if got := stringList(made, "createApplication.application.tokenFields"); strings.Join(got, " ") != "team badge" {
		t.Fatalf("create: %s", made.Raw)
	}
	if r := h.ok(h.gql(adminKey, create, M{"t": tid, "n": "lists nothing"})); r.size("createApplication.application.tokenFields") != 0 {
		t.Fatalf("create without a list: %s", r.Raw)
	}
	h.refusedOn(h.gql(adminKey, create, M{"t": tid, "n": "hidden", "f": []string{"rating"}}), "token_fields", "")

	// The application that ada signs in to.
	app := ""
	id, _, _ := strings.Cut(client, ":")
	for _, a := range h.ok(h.gql(adminKey, `query($t: ID!) { applications(tenantId: $t) { items { id clientId } } }`, M{"t": tid})).at("applications.items").([]any) {
		if a := a.(M); a["clientId"] == id {
			app = a["id"].(string)
		}
	}
	h.ok(h.gql(adminKey, setTheirs, M{"t": tid, "u": uid, "f": M{"badge": json.RawMessage("9007199254740991"), "team": "red", "rating": 5}}))
	login := func() string {
		t.Helper()
		token := h.ok(h.gql(client, loginMutation, M{"email": "ada@example.com", "password": password})).str("login.tokens.accessToken")
		raw, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[1])
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	userinfo := func() string { t.Helper(); return h.ok(h.gql(access, `{ userinfo { fields } }`, nil)).Raw }
	if c, u := login(), userinfo(); strings.Contains(c, `"fields"`) || !strings.Contains(u, `"fields":null`) {
		t.Fatalf("an application that lists nothing gets %s and %s", c, u)
	}
	set := h.ok(h.gql(adminKey, update, M{"t": tid, "a": app, "f": []string{"badge"}}))
	if r := h.ok(h.gql(adminKey, read, M{"t": tid, "a": app})); strings.Join(stringList(r, "application.tokenFields"), " ") != "badge" ||
		r.str("application.etag") != set.str("updateApplication.etag") || !strings.Contains(r.Raw, `"id":"`+app+`","tokenFields":["badge"]`) {
		t.Fatalf("read: %s", r.Raw)
	}
	const want = `"fields":{"badge":9007199254740991}`
	if c, u := login(), userinfo(); !strings.Contains(c, want) || !strings.Contains(u, want) {
		t.Fatalf("want %s in the claims %s and in %s", want, c, u)
	}

	// Null keeps the list; so does another change. A refused list changes nothing.
	for _, f := range [][]string{{"rating"}, {"nosuch"}, {"badge", "badge"}} {
		h.refusedOn(h.gql(adminKey, update, M{"t": tid, "a": app, "f": f}), "token_fields", "")
	}
	if r := h.ok(h.gql(adminKey, update, M{"t": tid, "a": app, "f": nil})); strings.Join(stringList(r, "updateApplication.tokenFields"), " ") != "badge" {
		t.Fatalf("null: %s", r.Raw)
	}
	// A listed field cannot be hidden.
	team := ""
	for _, f := range h.ok(h.gql(adminKey, listUserFields, M{"t": tid})).at("userFields").([]any) {
		if f := f.(M); f["name"] == "team" {
			team = f["id"].(string)
		}
	}
	h.fails(h.gql(adminKey, updateUserField, M{"t": tid, "f": team, "e": "admin", "v": false}), "user_field_in_token")
	if r := h.ok(h.gql(adminKey, update, M{"t": tid, "a": app, "f": []string{}})); r.size("updateApplication.tokenFields") != 0 {
		t.Fatalf("an empty list: %s", r.Raw)
	}
	if u := userinfo(); !strings.Contains(u, `"fields":null`) {
		t.Fatalf("after the list was emptied: %s", u)
	}
}

// Only a damaged database has such a value. Whoever would read it gets an
// internal error. A list, an unlock and an administrator's update without a tag
// go through without it. Neither an answer nor the log, the service's included,
// has any part of it, and the log names the user and the field each time.
func TestGraphQLDamagedFieldValue(t *testing.T) {
	const (
		login  = ` { tokens { accessToken } user { fields } }`
		me     = `{ me { fields } }`
		user   = `query($t: ID!, $u: ID!) { user(tenantId: $t, id: $u) { fields } }`
		users  = `query($t: ID!) { users(tenantId: $t) { items { id fields } } }`
		unlock = `mutation($t: ID!, $u: ID!) { unlockUser(tenantId: $t, id: $u) { id fields } }`
		update = `mutation($t: ID!, $u: ID!, $n: String, $f: UserFields, $m: String) {
			updateUser(tenantId: $t, id: $u, name: $n, fields: $f, ifMatch: $m) { id etag fields } }`
	)
	for _, c := range []struct {
		damaged string
		parts   []string // 'Z' is how the JSON package quotes a character
	}{
		{`Zebra-GIRAFFE`, []string{"Zebra", "GIRAFFE", "'Z'"}},
		{`8812088120881.5`, []string{"8812088120881"}},
		{`null`, nil},
		{`{"Zebra":"GIRAFFE"}`, []string{"Zebra", "GIRAFFE"}},
	} {
		for _, name := range []string{visibleName, hiddenName} {
			t.Run(name+" "+c.damaged, func(t *testing.T) {
				e := newExitEnv(t)
				ids := map[string]string{}
				for _, f := range e.ok(e.admin(listUserFields, M{})).at("userFields").([]any) {
					ids[f.(M)["name"].(string)] = f.(M)["id"].(string)
				}
				// damage puts the value into the field, and a good one into the other.
				damage := func() {
					t.Helper()
					values := map[string]json.RawMessage{}
					for n, v := range allValues {
						values[ids[n]] = json.RawMessage(`"` + v.(string) + `"`)
					}
					values[ids[name]] = json.RawMessage(c.damaged)
					e.setFields(e.tenantID, e.userID, values)
				}
				good, repair, repaired := hiddenPair, M{visibleName: "other"}, hiddenPair+`,"`+visibleName+`":"other"`
				if name == hiddenName {
					good, repair, repaired = visiblePair, M{hiddenName: "other"}, `"`+hiddenName+`":"other",`+visiblePair
				}
				// call checks what every request has in common: the answer, and what
				// both layers logged for it.
				call := func(how string, named bool, do func() result) result {
					t.Helper()
					before := len(e.logs.String())
					r := do()
					logs := e.logs.String()[before:]
					for _, part := range c.parts {
						if strings.Contains(logs, part) {
							t.Errorf("%s: the log has %s", how, part)
						}
						if strings.Contains(r.Raw+decodedTokens(t, r), part) {
							t.Errorf("%s: the answer has %s: %s", how, part, r.Raw)
						}
					}
					if has := strings.Contains(logs, e.userID) && strings.Contains(logs, ids[name]); has != named {
						t.Errorf("%s: the log names the user and the field: %v: %s", how, has, logs)
					}
					return r
				}
				refused := func(how string, do func() result) {
					t.Helper()
					if r := call(how, true, do); len(r.Errors) != 1 || r.Errors[0].Extensions.Code != "internal_error" {
						t.Errorf("%s: got %s, want internal_error", how, r.Raw)
					}
				}
				through := func(how, values string, named bool, do func() result) result {
					t.Helper()
					r := call(how, named, do)
					if len(r.Errors) != 0 || !strings.Contains(r.Raw, `"fields":{`+values+`}`) {
						t.Errorf("%s: got %s, want the values %s", how, r.Raw, values)
					}
					return r
				}
				admin := func(query string, vars M) func() result {
					vars["u"] = e.userID
					return func() result { return e.admin(query, vars) }
				}
				damage()

				// The user, who is stopped by a value that they would see only.
				readMe := func() result { return e.gql(e.access, me, nil) }
				signIn := func() result { return e.signIn(login) }
				if name == visibleName {
					refused("me", readMe)
					refused("login", signIn)
					refused("userinfo", func() result { return e.gql(e.access, `{ userinfo { fields } }`, nil) })
					refused("updateMe", func() result { return e.gql(e.access, `mutation { updateMe(name: "x") { fields } }`, nil) })
					refused("refresh", func() result {
						return e.gql(e.client, `mutation($rt: String!) { refresh(refreshToken: $rt) { accessToken } }`, M{"rt": e.refresh})
					})
				} else {
					through("me", good, false, readMe)
					through("login", good, false, signIn)
				}

				// The administrator.
				refused("user", admin(user, M{}))
				through("users", good, true, admin(users, M{}))
				through("unlockUser", good, true, admin(unlock, M{}))
				tag := through("updateUser", good, true, admin(update, M{"n": "Grace"})).str("updateUser.etag")
				u, err := e.env.Store.GetUser(context.Background(), e.tenantID, e.userID)
				if err != nil || u.Name != "Grace" || string(u.Fields[ids[name]]) != c.damaged {
					t.Fatalf("after an update of the name: %v, %+v", err, u)
				}
				// A tag covers every value, so with one the update is refused, also with
				// the tag just given and when it would repair the value.
				for _, m := range []string{tag, `"x"`} {
					refused("updateUser with ifMatch", admin(update, M{"n": "Ada", "m": m}))
					refused("a repair with ifMatch", admin(update, M{"f": repair, "m": m}))
				}

				// "*" compares nothing, so it is as no ifMatch.
				through("updateUser with ifMatch *", good, true, admin(update, M{"n": "Ada", "m": "*"}))
				through("a repair with ifMatch *", repaired, false, admin(update, M{"f": repair, "m": "*"}))
				damage()

				// Clearing or replacing the value repairs the user.
				through("a null", good, false, admin(update, M{"f": M{name: nil}}))
				through("user after a null", good, false, admin(user, M{}))
				e.ok(signIn())
				damage()
				through("a new value", repaired, false, admin(update, M{"f": repair}))
				through("user after a new value", repaired, false, admin(user, M{}))
				e.ok(signIn())
			})
		}
	}
}

// One request cannot read the sign-up list without limit, under many aliases.
func TestAliasedSignUpFieldsAreThrottled(t *testing.T) {
	h := newHarness(t, nil)
	_, client := h.tenant("acme")
	limited := &harness{t: t, env: h.env, logs: h.logs}
	limited.srv = limited.serve(func(s *setup) { s.API.Limiter = fixedLimiter(3) })
	r := limited.gql(client, `{ a: signUpFields { name } b: signUpFields { name } c: signUpFields { name } d: signUpFields { name } e: signUpFields { name } }`, nil)
	answered, refused := 0, 0
	for _, alias := range []string{"a", "b", "c", "d", "e"} {
		switch {
		case r.codeAt(alias) == "rate_limited" && r.at(alias) == nil:
			refused++
		case r.codeAt(alias) == "" && r.size(alias) == 0:
			answered++
		}
	}
	if answered != 3 || refused != 2 {
		t.Fatalf("%d answered and %d refused, want 3 and 2: %s", answered, refused, r.Raw)
	}
}
