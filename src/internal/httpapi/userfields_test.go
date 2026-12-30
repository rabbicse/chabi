package httpapi_test

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/httpapi"
	"github.com/rabbicse/chabi/src/internal/ratelimit"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

// TestUserFieldsAreSentAsStored: a client decodes exactly the stored value, and
// only one that the reader may see. The answers escape HTML on the wire (see
// TestInjectionPayloadsAreInert), so the bytes there can differ.
func TestUserFieldsAreSentAsStored(t *testing.T) {
	h := newHarness(t, nil)
	tenant := h.expect(h.do("POST", "/api/v1/tenants", adminKey, M{"slug": "acme", "name": "Acme"}), 201, "").get(t, "id")
	tp := "/api/v1/tenants/" + tenant
	app := h.expect(h.do("POST", tp+"/applications", adminKey, M{"name": "web", "type": "public"}), 201, "")
	if !strings.Contains(app.Raw, `"token_fields":[]`) {
		t.Fatalf("no empty token_fields in %s", app.Raw)
	}
	created := h.expect(h.do("POST", tp+"/users", adminKey, M{"email": "ada@example.com", "password": password}), 201, "")
	if !strings.Contains(created.Raw, `"fields":{}`) {
		t.Fatalf("no empty fields in %s", created.Raw)
	}
	id := created.get(t, "id")

	const note, rating = `"<b>R&D</b> \"é\" \\u003c \u2028\t"`, `9007199254740991`
	ctx, at := context.Background(), time.Now().UTC().Truncate(time.Millisecond)
	for _, f := range []*domain.UserField{{ID: "f-note", Name: "note", Type: domain.UserFieldString, VisibleToUser: true},
		{ID: "f-rating", Name: "rating", Type: domain.UserFieldInteger}} {
		f.TenantID, f.Edit, f.CreatedAt, f.UpdatedAt = tenant, domain.UserFieldEditAdmin, at, at
		if err := h.env.Store.CreateUserField(ctx, f); err != nil {
			t.Fatal(err)
		}
	}
	u, err := h.env.Store.GetUser(ctx, tenant, id)
	if err != nil {
		t.Fatal(err)
	}
	u.Fields = map[string]json.RawMessage{"f-note": json.RawMessage(note), "f-rating": json.RawMessage(rating)}
	if err := h.env.Store.UpdateUser(ctx, u, u.UpdatedAt); err != nil {
		t.Fatal(err)
	}

	login := h.expect(h.do("POST", "/api/v1/auth/login", "", M{"client_id": app.get(t, "client_id"),
		"email": "ada@example.com", "password": password}), 200, "")
	var tokens struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(login.Body.Data, &tokens); err != nil {
		t.Fatal(err)
	}
	onWire := strings.NewReplacer("<", `\u003c`, ">", `\u003e`, "&", `\u0026`).Replace(note)
	toUser, toAdmin := `"fields":{"note":`+onWire+`}`, `"fields":{"note":`+onWire+`,"rating":`+rating+`}`
	for _, c := range []struct {
		what, want string
		r          response
	}{
		{"sign-in", toUser, login},
		{"profile", toUser, h.expect(h.do("GET", "/api/v1/users/me", tokens.AccessToken, nil), 200, "")},
		{"user", toAdmin, h.expect(h.do("GET", tp+"/users/"+id, adminKey, nil), 200, "")},
		{"users", toAdmin, h.expect(h.do("GET", tp+"/users", adminKey, nil), 200, "")},
	} {
		if !strings.Contains(c.r.Raw, c.want) {
			t.Errorf("%s: no %s in %s", c.what, c.want, c.r.Raw)
		}
	}
}

// fieldBody is a field as it is sent.
type fieldBody struct {
	ID               string   `json:"id"`
	TenantID         string   `json:"tenant_id"`
	Name             string   `json:"name"`
	Label            string   `json:"label"`
	Type             string   `json:"type"`
	Options          []string `json:"options"`
	MaxLength        int      `json:"max_length"`
	Edit             string   `json:"edit"`
	VisibleToUser    bool     `json:"visible_to_user"`
	RequiredAtSignUp bool     `json:"required_at_sign_up"`
}

func TestUserFieldRoutes(t *testing.T) {
	h := newHarness(t, nil)
	tenant, client := h.tenant("acme")
	adminID, admin, _ := h.user(client, "admin@example.com")
	h.makeAdmin(tenant, adminID)
	_, plain, _ := h.user(client, "ada@example.com")
	fields := "/api/v1/tenants/" + tenant + "/user-fields"

	if r := h.expect(h.do("GET", fields, admin, nil), 200, ""); string(r.Body.Data) != "[]" {
		t.Fatalf("want an empty list: %s", r.Raw)
	}

	// Create: only the needed properties, then all of them.
	first := h.expect(h.do("POST", fields, admin, M{"name": "badge", "label": " Badge ", "type": "integer"}), 201, "")
	badge := data[fieldBody](t, first)
	if badge.ID == "" || !reflect.DeepEqual(badge, fieldBody{ID: badge.ID, TenantID: tenant, Name: "badge", Label: "Badge",
		Type: "integer", Options: []string{}, Edit: "admin"}) {
		t.Fatalf("created: %s", first.Raw)
	}
	h.env.Clock.Advance(time.Second)
	body := M{"name": "team", "label": "Team", "type": "string", "options": []string{"red", "blue"}, "max_length": 20,
		"edit": "user", "visible_to_user": true, "required_at_sign_up": true}
	made := h.expect(h.do("POST", fields, adminKey, body, "Idempotency-Key", "team-1"), 201, "")
	team := data[fieldBody](t, made)
	if !reflect.DeepEqual(team, fieldBody{team.ID, tenant, "team", "Team", "string", []string{"red", "blue"}, 20, "user", true, true}) {
		t.Fatalf("created: %s", made.Raw)
	}
	replay := h.expect(h.do("POST", fields, adminKey, body, "Idempotency-Key", "team-1"), 201, "")
	if replay.Header.Get("Idempotent-Replayed") != "true" || replay.get(t, "id") != team.ID {
		t.Fatalf("not a replay: %v %s", replay.Header, replay.Raw)
	}
	h.expect(h.do("POST", fields, admin, body), 409, "name_taken")

	// Input that is refused names its field.
	for name, body := range map[string]M{
		"name":                {"name": "Team", "label": "x", "type": "string"},
		"label":               {"name": "x", "type": "string"},
		"type":                {"name": "x", "label": "x", "type": "date"},
		"options":             {"name": "x", "label": "x", "type": "string", "options": []string{"a", "a"}},
		"max_length":          {"name": "x", "label": "x", "type": "boolean", "max_length": 5},
		"edit":                {"name": "x", "label": "x", "type": "string", "edit": "nobody"},
		"visible_to_user":     {"name": "x", "label": "x", "type": "string", "edit": "user", "visible_to_user": false},
		"required_at_sign_up": {"name": "x", "label": "x", "type": "string", "required_at_sign_up": true},
	} {
		if r := h.expect(h.do("POST", fields, admin, body), 400, "validation_failed"); field(r, name) == "" {
			t.Errorf("the refusal does not name %s: %s", name, r.Raw)
		}
	}
	h.expect(h.do("POST", fields, admin, M{"name": "x", "label": "x", "type": "string", "colour": "red"}), 400, "invalid_json")

	// Read: the list is oldest first, and has no paging.
	list := h.expect(h.do("GET", fields, admin, nil), 200, "")
	if got := data[[]fieldBody](t, list); !reflect.DeepEqual(got, []fieldBody{badge, team}) || list.Body.Meta.Pagination != nil {
		t.Fatalf("list: %s", list.Raw)
	}
	one := fields + "/" + team.ID
	got := h.expect(h.do("GET", one, admin, nil), 200, "")
	tag := etag(t, got)
	if tag != etag(t, made) || !reflect.DeepEqual(data[fieldBody](t, got), team) {
		t.Fatalf("read: %s", got.Raw)
	}
	if r := h.do("GET", one, admin, nil, "If-None-Match", tag); r.Status != 304 || r.Raw != "" {
		t.Fatalf("If-None-Match with the current tag: %d %s", r.Status, r.Raw)
	}

	// Update: null and what is left out keep their value; name and type cannot change.
	updated := h.expect(h.do("PATCH", one, admin, M{"label": "Your team", "options": nil, "required_at_sign_up": false}, "If-Match", tag), 200, "")
	team.Label, team.RequiredAtSignUp = "Your team", false
	if !reflect.DeepEqual(data[fieldBody](t, updated), team) || etag(t, updated) == tag {
		t.Fatalf("updated: %s", updated.Raw)
	}
	h.expect(h.do("PATCH", one, admin, M{"label": "Late"}, "If-Match", tag), 412, "precondition_failed")
	for name, value := range map[string]string{"name": "squad", "type": "integer"} {
		if r := h.expect(h.do("PATCH", one, admin, M{name: value}), 400, "validation_failed"); field(r, name) == "" {
			t.Errorf("the refusal does not name %s: %s", name, r.Raw)
		}
	}

	// Who may: administrators of this tenant and the root key. Another
	// tenant's administrator reaches neither this path nor, under their own,
	// this field.
	other, otherClient := h.tenant("other")
	otherID, otherAdmin, _ := h.user(otherClient, "admin@example.com")
	h.makeAdmin(other, otherID)
	calls := func(fields string) []response {
		var out []response
		for _, who := range []string{plain, otherAdmin, ""} {
			out = append(out, h.do("POST", fields, who, M{"name": "x", "label": "x", "type": "string"}), h.do("GET", fields, who, nil),
				h.do("GET", fields+"/"+team.ID, who, nil), h.do("PATCH", fields+"/"+team.ID, who, M{"label": "x"}),
				h.do("DELETE", fields+"/"+team.ID, who, nil))
		}
		return out
	}
	for i, r := range calls(fields) {
		if want := []int{403, 403, 401}[i/5]; r.Status != want {
			t.Errorf("call %d on another's fields: got %d, want %d: %s", i, r.Status, want, r.Raw)
		}
	}
	theirs := "/api/v1/tenants/" + other + "/user-fields"
	if r := h.expect(h.do("GET", theirs, otherAdmin, nil), 200, ""); string(r.Body.Data) != "[]" {
		t.Fatalf("a tenant sees another's fields: %s", r.Raw)
	}
	h.expect(h.do("GET", theirs+"/"+team.ID, otherAdmin, nil), 404, "not_found")
	h.expect(h.do("PATCH", theirs+"/"+team.ID, otherAdmin, M{"label": "x"}), 404, "not_found")
	h.expect(h.do("DELETE", theirs+"/"+team.ID, otherAdmin, nil), 404, "not_found")
	if r := h.expect(h.do("GET", one, admin, nil), 200, ""); etag(t, r) != etag(t, updated) {
		t.Fatalf("a refused call changed the field: %s", r.Raw)
	}

	// Delete, and the name is free again.
	if r := h.expect(h.do("DELETE", one, admin, nil), 204, ""); r.Raw != "" {
		t.Fatalf("a delete has a body: %s", r.Raw)
	}
	h.expect(h.do("GET", one, admin, nil), 404, "not_found")
	h.expect(h.do("DELETE", one, admin, nil), 404, "not_found")
	h.expect(h.do("POST", fields, admin, M{"name": "team", "label": "Team", "type": "string"}), 201, "")

	// At most 30: there are two now.
	for i := range 28 {
		h.expect(h.do("POST", fields, admin, M{"name": fmt.Sprintf("f%d", i), "label": "x", "type": "boolean"}), 201, "")
	}
	h.expect(h.do("POST", fields, admin, M{"name": "one_more", "label": "x", "type": "boolean"}), 409, "user_field_limit_reached")
}

func TestSignUpFieldsRoute(t *testing.T) {
	const path, origin = "/api/v1/auth/sign-up-fields", "https://app.example.com"
	h := newHarness(t, nil)
	tenant, confidential := h.tenant("acme")
	tp := "/api/v1/tenants/" + tenant
	public := h.expect(h.do("POST", tp+"/applications", adminKey,
		M{"name": "spa", "type": "public", "allowed_origins": []string{origin}}), 201, "").get(t, "client_id")
	spa := path + "?client_id=" + public

	if r := h.expect(h.do("GET", spa, "", nil), 200, ""); string(r.Body.Data) != "[]" {
		t.Fatalf("want an empty list: %s", r.Raw)
	}
	for _, f := range []M{
		{"name": "team", "label": "Team", "type": "string", "options": []string{"red", "blue"}, "max_length": 20, "edit": "user", "required_at_sign_up": true},
		{"name": "rating", "label": "Rating", "type": "integer"},
		{"name": "badge", "label": "Badge", "type": "integer", "visible_to_user": true},
		{"name": "news", "label": "News", "type": "boolean", "edit": "user"},
	} {
		h.expect(h.do("POST", tp+"/user-fields", adminKey, f), 201, "")
		h.env.Clock.Advance(time.Second)
	}
	// What the form needs and no more: no ID, and neither rating nor badge,
	// which only administrators edit.
	const want = `[{"name":"team","label":"Team","type":"string","options":["red","blue"],"max_length":20,"required_at_sign_up":true},` +
		`{"name":"news","label":"News","type":"boolean","options":[],"max_length":0,"required_at_sign_up":false}]`
	wantFields := func(r response) {
		t.Helper()
		if h.expect(r, 200, ""); string(r.Body.Data) != want {
			t.Fatalf("got  %s\nwant %s", r.Body.Data, want)
		}
	}
	wantFields(h.do("GET", spa, "", nil))
	wantFields(h.do("GET", spa, "", nil, "Origin", origin))
	h.expect(h.do("GET", spa, "", nil, "Origin", "https://evil.example"), 403, "origin_not_allowed")
	h.expect(h.do("GET", path, "", nil), 401, "invalid_client")
	h.expect(h.do("GET", path+"?client_id=app_unknown", "", nil), 401, "invalid_client")

	// A confidential application needs HTTP Basic: a secret in the URL is not read.
	wantFields(h.do("GET", path, confidential, nil))
	id, secret, _ := strings.Cut(confidential, ":")
	h.expect(h.do("GET", path+"?client_id="+id, "", nil), 401, "invalid_client")
	h.expect(h.do("GET", path+"?client_id="+id+"&client_secret="+secret, "", nil), 401, "invalid_client")
	h.expect(h.do("GET", path, id+":wrong", nil), 401, "invalid_client")

	// Closing sign-up does not hide the list.
	h.closeSignUp(tenant)
	wantFields(h.do("GET", spa, "", nil))

	// It shares the limit of the other routes under /auth/.
	limited := &harness{t: t, env: h.env, srv: newServer(t, h.env, func(c *httpapi.Config) { c.Limiter = ratelimit.New(1, 1) })}
	wantFields(limited.do("GET", spa, "", nil))
	if r := limited.expect(limited.do("GET", spa, "", nil), 429, "rate_limited"); r.Header.Get("Retry-After") == "" {
		t.Error("the 429 does not say when to try again")
	}
}

// fieldWorld is a tenant with a field of each kind, an application that lists
// some of them for its tokens, and ada signed in to it.
type fieldWorld struct {
	*harness
	tenantID, base, client, appPath, id, access string
	fieldIDs                                    map[string]string
}

func newFieldWorld(t *testing.T) *fieldWorld {
	t.Helper()
	h := newHarness(t, nil)
	tenantID, client := h.tenant("acme")
	w := &fieldWorld{harness: h, tenantID: tenantID, base: "/api/v1/tenants/" + tenantID, client: client, fieldIDs: map[string]string{}}
	for _, f := range []M{
		{"name": "note", "type": "string", "edit": "user", "visible_to_user": true, "max_length": 20},
		{"name": "points", "type": "integer", "edit": "user", "visible_to_user": true},
		{"name": "news", "type": "boolean", "edit": "user", "visible_to_user": true},
		{"name": "badge", "type": "string", "edit": "admin", "visible_to_user": true},
		{"name": "risk", "type": "string", "edit": "admin", "visible_to_user": false},
	} {
		f["label"] = f["name"]
		w.fieldIDs[f["name"].(string)] = h.expect(h.do("POST", w.base+"/user-fields", adminKey, f), 201, "").get(t, "id")
	}
	apps := data[[]struct{ ID string }](t, h.expect(h.do("GET", w.base+"/applications", adminKey, nil), 200, ""))
	w.appPath = w.base + "/applications/" + apps[0].ID
	w.id, w.access, _ = h.user(client, "ada@example.com")
	return w
}

// fieldsIn is the text of the fields in an answer, as it was sent.
func fieldsIn(t *testing.T, r response) string {
	t.Helper()
	d := data[struct {
		Fields json.RawMessage `json:"fields"`
		User   struct {
			Fields json.RawMessage `json:"fields"`
		} `json:"user"`
	}](t, r)
	if d.Fields == nil {
		return string(d.User.Fields)
	}
	return string(d.Fields)
}

// raw is JSON that is sent as it stands, digits included.
func raw(s string) json.RawMessage { return json.RawMessage(s) }

const maxInteger = "9007199254740991"

// TestFieldValuesOverREST sends values in each request that takes them.
func TestFieldValuesOverREST(t *testing.T) {
	// Every write creates bob or changes ada, and answers with the user.
	type write struct {
		creates, admin bool
		send           func(w *fieldWorld, body M) response
	}
	writes := map[string]write{
		"register": {creates: true, send: func(w *fieldWorld, body M) response {
			body["email"], body["password"] = "bob@example.com", password
			return w.do("POST", "/api/v1/auth/register", w.client, body)
		}},
		"admin create": {creates: true, admin: true, send: func(w *fieldWorld, body M) response {
			body["email"], body["password"] = "bob@example.com", password
			return w.do("POST", w.base+"/users", adminKey, body)
		}},
		"own profile": {send: func(w *fieldWorld, body M) response {
			body["name"] = "Ada L"
			return w.do("PATCH", "/api/v1/users/me", w.access, body)
		}},
		"admin update": {admin: true, send: func(w *fieldWorld, body M) response {
			body["name"] = "Ada L"
			return w.do("PATCH", w.base+"/users/"+w.id, adminKey, body)
		}},
	}
	for name, wr := range writes {
		status := 200
		if wr.creates {
			status = 201
		}
		t.Run(name, func(t *testing.T) {
			w := newFieldWorld(t)
			set, all := `{"news":false,"note":"","points":-`+maxInteger+`}`, `{"news":false,"note":"","points":-`+maxInteger+`}`
			if wr.admin {
				set = `{"news":false,"note":"","points":-` + maxInteger + `,"badge":"gold","risk":"low"}`
				all = `{"badge":"gold","news":false,"note":"","points":-` + maxInteger + `,"risk":"low"}`
			}
			if got := fieldsIn(t, w.expect(wr.send(w, M{"fields": raw(set)}), status, "")); got != all {
				t.Errorf("fields = %s, want %s", got, all)
			}
			if wr.creates {
				return
			}
			for what, body := range map[string]M{"absent": {}, "null": {"fields": nil}, "empty": {"fields": M{}}} {
				if got := fieldsIn(t, w.expect(wr.send(w, body), 200, "")); got != all {
					t.Errorf("%s: fields = %s, want them unchanged: %s", what, got, all)
				}
			}
			want := strings.Replace(all, `"note":"",`, "", 1)
			if got := fieldsIn(t, w.expect(wr.send(w, M{"fields": raw(`{"note":null}`)}), 200, "")); got != want {
				t.Errorf("after null: fields = %s, want %s", got, want)
			}
		})
		if wr.creates {
			for what, body := range map[string]M{"absent": {}, "null": {"fields": nil}, "a null value": {"fields": raw(`{"note":null}`)}} {
				t.Run(name+"/"+what, func(t *testing.T) {
					w := newFieldWorld(t)
					if got := fieldsIn(t, w.expect(wr.send(w, body), 201, "")); got != `{}` {
						t.Errorf("fields = %s, want {}", got)
					}
				})
			}
		}
		t.Run(name+"/numbers", func(t *testing.T) {
			w := newFieldWorld(t)
			for _, bad := range []string{"9007199254740993", "-9007199254740992", `"5"`, "1.0", "1e3", "1.5", "true", "[5]", `{"a":5}`} {
				r := w.expect(wr.send(w, M{"fields": raw(`{"points":` + bad + `}`)}), 400, "validation_failed")
				if d := r.Body.Error.Details; len(d) != 1 || d["fields.points"] == "" {
					t.Errorf("%s is refused with %v, want fields.points", bad, d)
				}
				if strings.Contains(r.Raw, "9007199254740993") {
					t.Errorf("the refusal repeats the value: %s", r.Raw)
				}
			}
			if got := fieldsIn(t, w.expect(wr.send(w, M{"fields": raw(`{"points":` + maxInteger + `}`)}), status, "")); got != `{"points":`+maxInteger+`}` {
				t.Errorf("fields = %s, want every digit of %s", got, maxInteger)
			}
		})
		t.Run(name+"/names", func(t *testing.T) {
			w := newFieldWorld(t)
			for _, f := range []string{"no_such", "badge", "risk"} {
				if wr.admin && f != "no_such" {
					continue
				}
				r := w.expect(wr.send(w, M{"fields": M{f: "gold"}}), 400, "validation_failed")
				if r.Body.Error.Details["fields."+f] == "" {
					t.Errorf("%s: the refusal does not name it: %s", f, r.Raw)
				}
			}
			w.expect(wr.send(w, M{"fields": "gold"}), 400, "invalid_json")
			w.expect(wr.send(w, M{"fields": []string{"gold"}}), 400, "invalid_json")
		})
	}
}

// TestOPAQUERegistrationTakesFieldValues: they are sent with the start, checked
// there, and are in the user that the finish answers with.
func TestOPAQUERegistrationTakesFieldValues(t *testing.T) {
	h := newOPAQUEHarness(t, true, nil)
	h.expect(h.do("POST", "/api/v1/tenants/"+h.tenantID+"/user-fields", adminKey,
		M{"name": "points", "label": "Points", "type": "integer", "edit": "user", "visible_to_user": true}), 201, "")
	start := func(email string, fields any) response {
		req := b64(regRequest)
		return h.do("POST", opaqueSignUpStart, h.client, M{"email": email, "registration_request": req, "fields": fields})
	}
	for _, bad := range []string{"9007199254740993", `"5"`, "1.0"} {
		r := h.expect(start("bad@example.com", raw(`{"points":`+bad+`}`)), 400, "validation_failed")
		if r.Body.Error.Details["fields.points"] == "" {
			t.Errorf("%s: the refusal does not name the field: %s", bad, r.Raw)
		}
	}
	for i, c := range []struct {
		fields any
		want   string
	}{
		{raw(`{"points":` + maxInteger + `}`), `{"points":` + maxInteger + `}`},
		{raw(`{"points":null}`), `{}`},
		{nil, `{}`},
	} {
		id, record := h.registration(opaqueSignUpStart, h.client, M{"email": fmt.Sprintf("u%d@example.com", i), "fields": c.fields})
		r := h.expect(h.do("POST", opaqueSignUpEnd, h.client, M{"registration_id": id, "record": record}), 201, "")
		if got := fieldsIn(t, r); got != c.want {
			t.Errorf("fields = %s, want %s", got, c.want)
		}
	}
}

// TestOwnProfileNeedsANameOrAField: the name is no longer required, but an
// update must ask for something.
func TestOwnProfileNeedsANameOrAField(t *testing.T) {
	w := newFieldWorld(t)
	w.expect(w.do("PATCH", "/api/v1/users/me", w.access, M{"name": "Ada L"}), 200, "")
	r := w.expect(w.do("PATCH", "/api/v1/users/me", w.access, M{"fields": M{"note": "hello"}}), 200, "")
	if r.get(t, "name") != "Ada L" || fieldsIn(t, r) != `{"note":"hello"}` {
		t.Errorf("only the field may change: %s", r.Raw)
	}
	for what, body := range map[string]M{"nothing": {}, "fields null": {"fields": nil}, "no fields": {"fields": M{}}} {
		r := w.expect(w.do("PATCH", "/api/v1/users/me", w.access, body), 400, "validation_failed")
		if r.Body.Error.Details["name"] == "" {
			t.Errorf("%s: the refusal does not name name: %s", what, r.Raw)
		}
	}
}

// tokenFieldsOf reads the token_fields of an application.
func tokenFieldsOf(t *testing.T, r response) []string {
	t.Helper()
	return data[struct {
		TokenFields []string `json:"token_fields"`
	}](t, r).TokenFields
}

// TestTokenFieldsOverREST: an application names the fields of its tokens, and
// its tokens and UserInfo have them, digit for digit.
func TestTokenFieldsOverREST(t *testing.T) {
	w := newFieldWorld(t)
	want := func(r response, status int, names ...string) {
		t.Helper()
		if got := tokenFieldsOf(t, w.expect(r, status, "")); !reflect.DeepEqual(got, append([]string{}, names...)) {
			t.Errorf("token_fields = %v, want %v", got, names)
		}
	}
	patch := func(body M) response { return w.do("PATCH", w.appPath, adminKey, body) }
	want(w.do("POST", w.base+"/applications", adminKey, M{"name": "a", "type": "public", "token_fields": []string{"note"}}), 201, "note")
	want(w.do("POST", w.base+"/applications", adminKey, M{"name": "b", "type": "public"}), 201)
	want(patch(M{"token_fields": []string{"badge", "points"}}), 200, "badge", "points")
	want(patch(M{"name": "web"}), 200, "badge", "points")
	want(patch(M{"token_fields": nil}), 200, "badge", "points")
	many := []string{}
	for i := range 11 {
		many = append(many, fmt.Sprintf("f%d", i))
	}
	for what, names := range map[string][]string{"unknown": {"no_such"}, "hidden": {"risk"}, "twice": {"note", "note"}, "eleven": many} {
		r := w.expect(patch(M{"token_fields": names}), 400, "validation_failed")
		if r.Body.Error.Details["token_fields"] == "" {
			t.Errorf("%s: the refusal does not name token_fields: %s", what, r.Raw)
		}
	}
	want(w.do("GET", w.appPath, adminKey, nil), 200, "badge", "points")

	w.expect(w.do("PATCH", w.base+"/users/"+w.id, adminKey,
		M{"fields": raw(`{"badge":"gold","note":"n","risk":"high","points":` + maxInteger + `}`)}), 200, "")
	userinfo := func(access string) string {
		t.Helper()
		r := w.expect(w.do("GET", "/api/v1/oauth/userinfo", access, nil), 200, "")
		var out struct{ Fields json.RawMessage }
		if err := json.Unmarshal([]byte(r.Raw), &out); err != nil {
			t.Fatal(err)
		}
		return string(out.Fields)
	}
	login := w.expect(w.do("POST", "/api/v1/auth/login", w.client, M{"email": "ada@example.com", "password": password}), 200, "")
	const listed = `{"badge":"gold","points":` + maxInteger + `}`
	if got := payloads(t, login); len(got) == 0 || !strings.Contains(got[0], `"fields":`+listed) {
		t.Errorf("the access token has no %s: %v", listed, got)
	}
	access := login.get(t, "access_token")
	if got := userinfo(access); got != listed {
		t.Errorf("UserInfo has fields %s, want %s", got, listed)
	}

	// A listed field cannot be hidden. When it is deleted the list and UserInfo
	// drop it; a token that was issued before keeps the value.
	points := w.base + "/user-fields/" + w.fieldIDs["points"]
	w.expect(w.do("PATCH", points, adminKey, M{"visible_to_user": false, "edit": "admin"}), 409, "user_field_in_token")
	w.expect(w.do("DELETE", points, adminKey, nil), 204, "")
	want(w.do("GET", w.appPath, adminKey, nil), 200, "badge")
	if got := userinfo(access); got != `{"badge":"gold"}` {
		t.Errorf("UserInfo has fields %s after the deletion", got)
	}
	want(patch(M{"token_fields": []string{}}), 200)
	if got := userinfo(access); got != "" {
		t.Errorf("UserInfo has fields %s, and the application lists none", got)
	}
}

// TestADamagedValueStaysInTheStore: a stored value that no write lets in is
// neither answered nor logged. What would show it to its user is refused, before
// a session is opened or a refresh token is spent. A list goes without it, and it
// does not stop an administrator, who can also mend it, except with a tag in If-Match.
func TestADamagedValueStaysInTheStore(t *testing.T) {
	for what, c := range map[string]struct {
		field, stored string
		secrets       []string // what of it must not be seen
	}{
		"not JSON":               {"note", `DAMAGED-CANARY`, []string{"DAMAGED", "CANARY"}},
		"cut off":                {"note", `"DAMAGED-CANARY`, []string{"DAMAGED", "CANARY"}},
		"a decimal":              {"points", `1234512345.678967`, []string{"12345123", "678967"}},
		"null":                   {"note", `null`, nil},
		"an object":              {"note", `{"OBJECTKEY":"DAMAGED-CANARY"}`, []string{"OBJECTKEY", "DAMAGED"}},
		"a number in a text":     {"note", `1234512345`, []string{"12345123"}},
		"a text in a number":     {"points", `"DAMAGED-CANARY"`, []string{"DAMAGED", "CANARY"}},
		"a text in a true/false": {"news", `"DAMAGED-CANARY"`, []string{"DAMAGED", "CANARY"}},
	} {
		t.Run(what, func(t *testing.T) {
			w := newFieldWorld(t)
			w.expect(w.do("PATCH", w.appPath, adminKey, M{"token_fields": []string{"note", "points", "news"}}), 200, "")
			w.expect(w.do("PATCH", w.base+"/users/"+w.id, adminKey, M{"fields": M{"badge": "gold"}}), 200, "")

			// The same store and keys, with the log of both layers kept.
			logs := &logBuffer{}
			log := slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
			svc, err := service.New(w.env.Store, testutil.KeyRing(t), w.env.Mail, service.Options{Issuer: "https://id.test",
				PBKDF2Iterations: 1000, MaxFailedLogins: 3, LockoutDuration: 10 * time.Minute, SynchronousMail: true, Clock: w.env.Clock.Now}, log)
			if err != nil {
				t.Fatal(err)
			}
			w.srv = httptest.NewServer(httpapi.New(svc, httpapi.Config{AdminKey: adminKey, Version: "test"}, log))
			t.Cleanup(w.srv.Close)

			signIn := func() response {
				return w.do("POST", "/api/v1/auth/login", w.client, M{"email": "ada@example.com", "password": password})
			}
			login := w.expect(signIn(), 200, "")
			access, refresh := login.get(t, "access_token"), login.get(t, "refresh_token")
			sessions := func() int {
				t.Helper()
				return w.expect(w.do("GET", "/api/v1/users/me/sessions", access, nil), 200, "").Body.Meta.Pagination.Total
			}
			store := func(value json.RawMessage) {
				t.Helper()
				u, err := w.env.Store.GetUser(context.Background(), w.tenantID, w.id)
				if err != nil {
					t.Fatal(err)
				}
				delete(u.Fields, w.fieldIDs[c.field])
				if value != nil {
					u.Fields[w.fieldIDs[c.field]] = value
				}
				if err := w.env.Store.UpdateUser(context.Background(), u, u.UpdatedAt); err != nil {
					t.Fatal(err)
				}
			}
			before := sessions()
			store(json.RawMessage(c.stored))

			answers := map[string]response{
				"sign-in":       signIn(),
				"refresh":       w.do("POST", "/api/v1/auth/refresh", w.client, M{"refresh_token": refresh}),
				"userinfo":      w.do("GET", "/api/v1/oauth/userinfo", access, nil),
				"own profile":   w.do("GET", "/api/v1/users/me", access, nil),
				"administrator": w.do("GET", w.base+"/users/"+w.id, adminKey, nil),
			}
			for what, r := range answers {
				if r.Status != 500 || r.code() != "internal_error" || r.Header.Get("ETag") != "" {
					t.Errorf("%s: got %d %s, want internal_error and no ETag", what, r.Status, r.Raw)
				}
			}
			if got := sessions(); got != before {
				t.Errorf("%d sessions, want the %d from before the refused sign-in", got, before)
			}
			// Each answer that leaves the value out logs it itself: only what comes
			// after the call counts, as the refusals name the field too.
			if !strings.Contains(logs.String(), w.fieldIDs[c.field]) {
				t.Error("the log does not say which field is damaged")
			}
			leftOut := `"user_id":"` + w.id + `","field_id":"` + w.fieldIDs[c.field] + `"`
			loggedSince := func(what string, seen int) {
				t.Helper()
				if !strings.Contains(logs.String()[seen:], leftOut) {
					t.Errorf("%s: the log does not name the user and the field", what)
				}
			}
			seen := len(logs.String())
			list := w.expect(w.do("GET", w.base+"/users", adminKey, nil), 200, "")
			loggedSince("user list", seen)
			users := data[[]struct {
				ID     string
				Fields map[string]json.RawMessage
			}](t, list)
			if len(users) != 1 || users[0].ID != w.id || len(users[0].Fields) != 1 || string(users[0].Fields["badge"]) != `"gold"` {
				t.Errorf("want ada in the list with her badge only: %s", list.Raw)
			}
			answers["users"] = list

			// An administrator can still change and unlock her. The value stays as it
			// is and is left out, and the log says so each time.
			user, id := w.base+"/users/"+w.id, w.fieldIDs[c.field]
			stored := func() string {
				t.Helper()
				u, err := w.env.Store.GetUser(context.Background(), w.tenantID, w.id)
				if err != nil {
					t.Fatal(err)
				}
				return string(u.Fields[id])
			}
			update := func(body M, headers ...string) response { return w.do("PATCH", user, adminKey, body, headers...) }
			for what, send := range map[string]func() response{
				"admin update": func() response { return update(M{"name": "Ada L", "fields": M{"badge": "silver"}}) },
				"admin unlock": func() response { return w.do("POST", user+"/unlock", adminKey, nil) },
			} {
				seen := len(logs.String())
				r := w.expect(send(), 200, "")
				answers[what] = r
				if strings.Contains(fieldsIn(t, r), c.field) || !strings.Contains(fieldsIn(t, r), `"badge"`) {
					t.Errorf("%s: want the badge only: %s", what, r.Raw)
				}
				loggedSince(what, seen)
				if stored() != c.stored {
					t.Errorf("%s changes the stored value to %s", what, stored())
				}
			}
			// With a tag in If-Match nothing goes through, whatever the tag: a tag
			// covers every value, and there is none for a damaged one.
			for _, tag := range []string{`"stale"`, answers["admin update"].Header.Get("ETag")} {
				r := update(M{"name": "Not written", "fields": M{c.field: nil}}, "If-Match", tag)
				answers["admin update with If-Match "+tag] = w.expect(r, 500, "internal_error")
			}
			if u, err := w.env.Store.GetUser(context.Background(), w.tenantID, w.id); err != nil || u.Name != "Ada L" || stored() != c.stored {
				t.Errorf("an update with If-Match was written: %v, %v", u, err)
			}
			// "*" compares nothing, so it is as no If-Match.
			seen = len(logs.String())
			r := w.expect(update(M{"name": "Ada M"}, "If-Match", "*"), 200, "")
			answers["admin update with If-Match *"] = r
			if strings.Contains(fieldsIn(t, r), c.field) || stored() != c.stored {
				t.Errorf("If-Match *: stored %q, answered %s", stored(), r.Raw)
			}
			loggedSince("If-Match *", seen)
			// She can be mended: the value is cleared, or replaced.
			mended := map[string]string{"note": `"mended"`, "points": "7", "news": "true"}[c.field]
			for _, value := range []string{"null", mended} {
				store(json.RawMessage(c.stored))
				r := w.expect(update(M{"fields": raw(`{"` + c.field + `":` + value + `}`)}), 200, "")
				answers["mended with "+value] = r
				want := value
				if value == "null" {
					want = ""
				}
				if stored() != want || strings.Contains(fieldsIn(t, r), `"`+c.field+`":`+value) != (value == mended) {
					t.Errorf("%s: stored %q, answered %s", value, stored(), r.Raw)
				}
				w.expect(w.do("GET", user, adminKey, nil), 200, "")
				w.expect(signIn(), 200, "")
			}

			for _, secret := range append(c.secrets, "invalid character") {
				for what, r := range answers {
					if strings.Contains(fmt.Sprintln(r.Header)+r.Raw, secret) {
						t.Errorf("%s has %q of the value: %s", what, secret, r.Raw)
					}
				}
				if strings.Contains(logs.String(), secret) {
					t.Errorf("the log has %q", secret)
				}
			}
			if strings.Contains(logs.String(), "panic recovered") {
				t.Error("a damaged value makes a handler panic")
			}

			// Without the value everything works again, with the same refresh token.
			store(nil)
			w.expect(w.do("POST", "/api/v1/auth/refresh", w.client, M{"refresh_token": refresh}), 200, "")
			w.expect(signIn(), 200, "")
		})
	}
}
