package httpapi_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/httpapi"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

// send is harness.do with headers that may repeat: each value of hdr is sent
// as its own header line, empty values included.
func (h *harness) send(method, path, auth string, body any, hdr http.Header) response {
	h.t.Helper()
	var rd io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(method, h.srv.URL+path, rd)
	if rd != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if auth != "" {
		req.Header.Set("Authorization", "Bearer "+auth)
	}
	for k, vs := range hdr {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	out := response{Status: res.StatusCode, Header: res.Header, Raw: string(raw)}
	_ = json.Unmarshal(raw, &out.Body)
	return out
}

var tagRe = regexp.MustCompile(`^"[A-Za-z0-9_-]{22}"$`)

// etag returns the response's ETag, failing unless it is a strong tag.
func etag(t *testing.T, r response) string {
	t.Helper()
	tag := r.Header.Get("ETag")
	if !tagRe.MatchString(tag) {
		t.Fatalf("ETag %q is not a strong entity tag\nbody: %s", tag, r.Raw)
	}
	return tag
}

func field(r response, name string) string {
	if r.Body.Error == nil {
		return ""
	}
	return r.Body.Error.Details[name]
}

// tagged is one resource with an entity tag: where to read it, who may, and
// writes that change it.
type tagged struct {
	name   string
	get    string
	auth   string
	writes []write
}

type write struct {
	method, path string
	body         M
}

// conditionalFixture is ada's tenant with a role, social sign-in on, and
// every resource that carries a tag.
type conditionalFixture struct {
	*socialHarness
	roleID    string
	groupPath string
	fieldPath string
	all       []tagged
}

func newConditionalFixture(t *testing.T) *conditionalFixture {
	t.Helper()
	h := newSocialHarness(t, true, nil)
	tp := "/api/v1/tenants/" + h.tenantID
	role := h.expect(h.do("POST", tp+"/roles", adminKey, M{"name": "editor"}), 201, "")
	roleID := role.get(t, "id")
	groupPath := tp + "/groups/" + h.expect(h.do("POST", tp+"/groups", adminKey, M{"name": "staff"}), 201, "").get(t, "id")
	fieldPath := tp + "/user-fields/" + h.expect(h.do("POST", tp+"/user-fields", adminKey,
		M{"name": "team", "label": "Team", "type": "string"}), 201, "").get(t, "id")
	f := &conditionalFixture{socialHarness: h, roleID: roleID, groupPath: groupPath, fieldPath: fieldPath}
	f.all = []tagged{
		{"tenant", tp, adminKey, []write{{"PATCH", tp, M{"name": "Acme Two"}}}},
		{"application", tp + "/applications/" + h.appID("web"), adminKey,
			[]write{{"PATCH", tp + "/applications/" + h.appID("web"), M{"name": "web two"}}}},
		{"user", tp + "/users/" + h.userID, adminKey, []write{{"PATCH", tp + "/users/" + h.userID, M{"name": "Ada L"}}}},
		{"role", tp + "/roles/" + roleID, adminKey, []write{
			{"PATCH", tp + "/roles/" + roleID, M{"description": "edits"}},
			{"PUT", tp + "/roles/" + roleID + "/permissions", M{"permissions": []string{}}},
		}},
		{"group", groupPath, adminKey, []write{{"PATCH", groupPath, M{"description": "everyone"}}}},
		{"user field", fieldPath, adminKey, []write{{"PATCH", fieldPath, M{"label": "Team name"}}}},
		{"me", "/api/v1/users/me", h.access, []write{{"PATCH", "/api/v1/users/me", M{"name": "Ada M"}}}},
		// The policy carries the tenant's tag.
		{"policy", tp + "/policy", adminKey, []write{{"PATCH", tp + "/policy", M{"password_min_length": 20}}}},
	}
	return f
}

func TestETagHeaders(t *testing.T) {
	f := newConditionalFixture(t)
	tp := "/api/v1/tenants/" + f.tenantID

	// Creates: 201 with the tag a read of the new resource gives.
	creates := []struct{ path, get string }{
		{"/api/v1/tenants", "/api/v1/tenants/"},
		{tp + "/applications", tp + "/applications/"},
		{tp + "/users", tp + "/users/"},
		{tp + "/roles", tp + "/roles/"},
		{tp + "/groups", tp + "/groups/"},
		{tp + "/user-fields", tp + "/user-fields/"},
	}
	bodies := []M{{"slug": "beta", "name": "Beta"}, {"name": "mobile"}, {"email": "bob@example.com", "password": password}, {"name": "viewer"}, {"name": "crew"},
		{"name": "badge", "label": "Badge", "type": "integer"}}
	for i, c := range creates {
		r := f.expect(f.do("POST", c.path, adminKey, bodies[i]), 201, "")
		got := f.expect(f.do("GET", c.get+r.get(t, "id"), adminKey, nil), 200, "")
		if etag(t, r) != etag(t, got) {
			t.Fatalf("POST %s: ETag %s, but a read gives %s", c.path, etag(t, r), etag(t, got))
		}
	}
	// A permission has no tag.
	if r := f.expect(f.do("POST", tp+"/permissions", adminKey, M{"name": "docs:read"}), 201, ""); r.Header.Get("ETag") != "" {
		t.Fatalf("a permission create has an ETag: %q", r.Header.Get("ETag"))
	}

	// Reads and updates of every tagged resource.
	for _, res := range f.all {
		before := etag(t, f.expect(f.do("GET", res.get, res.auth, nil), 200, ""))
		for _, w := range res.writes {
			upd := f.expect(f.do(w.method, w.path, res.auth, w.body), 200, "")
			after := etag(t, f.expect(f.do("GET", res.get, res.auth, nil), 200, ""))
			if etag(t, upd) != after {
				t.Fatalf("%s %s: ETag %s, but a read gives %s", w.method, w.path, etag(t, upd), after)
			}
			if after == before {
				t.Fatalf("%s %s did not change the ETag", w.method, w.path)
			}
			before = after
		}
	}
	// /users/me shows the user's roles and permissions too, and so does its
	// tag: a role assigned, or a permission added to one of the user's
	// roles, changes it, though the user record (and its admin tag) stays.
	me := func() string { return etag(t, f.expect(f.do("GET", "/api/v1/users/me", f.access, nil), 200, "")) }
	adminTag := func() string { return etag(t, f.expect(f.do("GET", tp+"/users/"+f.userID, adminKey, nil), 200, "")) }
	t0, admin0 := me(), adminTag()
	if r := f.do("GET", "/api/v1/users/me", f.access, nil, "If-None-Match", t0); r.Status != http.StatusNotModified {
		t.Fatalf("GET /users/me with its own tag: %d", r.Status)
	}
	f.expect(f.do("PUT", tp+"/users/"+f.userID+"/roles/"+f.roleID, adminKey, nil), 204, "")
	t1 := me()
	if t1 == t0 {
		t.Fatal("assigning a role did not change the /users/me tag")
	}
	if adminTag() != admin0 {
		t.Fatal("assigning a role changed the admin tag of the user")
	}
	f.expect(f.do("GET", "/api/v1/users/me", f.access, nil, "If-None-Match", t0), 200, "")
	f.expect(f.do("PATCH", "/api/v1/users/me", f.access, M{"name": "Ada R"}, "If-Match", t0), 412, "precondition_failed")
	f.expect(f.do("POST", tp+"/permissions", adminKey, M{"name": "docs:write"}), 201, "")
	f.expect(f.do("PUT", tp+"/roles/"+f.roleID+"/permissions", adminKey, M{"permissions": []string{"docs:write"}}), 200, "")
	t2 := me()
	if t2 == t1 {
		t.Fatal("a permission added to the user's role did not change the /users/me tag")
	}
	f.expect(f.do("GET", "/api/v1/users/me", f.access, nil, "If-None-Match", t1), 200, "")
	f.expect(f.do("PATCH", "/api/v1/users/me", f.access, M{"name": "Ada R"}, "If-Match", t1), 412, "precondition_failed")
	upd := f.expect(f.do("PATCH", "/api/v1/users/me", f.access, M{"name": "Ada R"}, "If-Match", t2), 200, "")
	if etag(t, upd) != me() {
		t.Fatal("PATCH /users/me does not return the tag a read gives")
	}
	if !strings.Contains(upd.Raw, `"docs:write"`) {
		t.Fatalf("PATCH /users/me does not show the profile it tags: %s", upd.Raw)
	}

	// An identity provider has a tag on its PUT; the read after an update
	// matches it through If-Match.
	idp := etag(t, f.configure("google", true))
	f.expect(f.send("PUT", f.idpPath("google"), adminKey, M{"enabled": false}, http.Header{"If-Match": {idp}}), 200, "")

	// Lists carry no tag.
	for _, path := range []string{"/api/v1/tenants", tp + "/applications", tp + "/users", tp + "/roles", tp + "/permissions", tp + "/identity-providers",
		tp + "/user-fields", tp + "/invitations", tp + "/groups", f.groupPath + "/roles", f.groupPath + "/members", tp + "/users/" + f.userID + "/groups"} {
		if r := f.expect(f.do("GET", path, adminKey, nil), 200, ""); r.Header.Get("ETag") != "" {
			t.Fatalf("GET %s has an ETag", path)
		}
	}
}

func TestIfNoneMatchGives304(t *testing.T) {
	f := newConditionalFixture(t)
	for _, res := range f.all {
		tag := etag(t, f.expect(f.do("GET", res.get, res.auth, nil), 200, ""))
		for _, inm := range []string{tag, "W/" + tag, "*", `"other", ` + tag, `W/"other",` + tag} {
			r := f.do("GET", res.get, res.auth, nil, "If-None-Match", inm)
			if r.Status != http.StatusNotModified || r.Raw != "" || r.Header.Get("ETag") != tag {
				t.Fatalf("%s with If-None-Match %s: %d, ETag %q, body %q; want 304 with the ETag and no body",
					res.name, inm, r.Status, r.Header.Get("ETag"), r.Raw)
			}
		}
		if r := f.expect(f.do("GET", res.get, res.auth, nil, "If-None-Match", `"other"`), 200, ""); etag(t, r) != tag {
			t.Fatalf("%s: a non-matching If-None-Match changed the ETag", res.name)
		}
		for _, bad := range []string{"abc", `"a" "b"`, `"a",,`, " "} {
			r := f.expect(f.send("GET", res.get, res.auth, nil, http.Header{"If-None-Match": {bad}}), 400, "validation_failed")
			if field(r, "if_none_match") == "" {
				t.Fatalf("%s: If-None-Match %q refused without naming the field: %s", res.name, bad, r.Raw)
			}
		}
	}
	// A resource that does not exist is not_found, whatever the condition.
	f.expect(f.do("GET", "/api/v1/tenants/"+f.tenantID+"/roles/nope", adminKey, nil, "If-None-Match", "*"), 404, "not_found")
}

func TestIfMatchOverHTTP(t *testing.T) {
	f := newConditionalFixture(t)
	for _, res := range f.all {
		for _, w := range res.writes {
			tag := etag(t, f.expect(f.do("GET", res.get, res.auth, nil), 200, ""))
			stale := `"AAAAAAAAAAAAAAAAAAAAAA"`
			r := f.expect(f.do(w.method, w.path, res.auth, w.body, "If-Match", stale), 412, "precondition_failed")
			if r.Header.Get("ETag") != "" {
				t.Fatalf("%s %s: a 412 carries an ETag", w.method, w.path)
			}
			if now := etag(t, f.expect(f.do("GET", res.get, res.auth, nil), 200, "")); now != tag {
				t.Fatalf("%s %s: a refused write changed the resource", w.method, w.path)
			}
			// A list with the current tag, then *, both pass.
			ok := f.expect(f.do(w.method, w.path, res.auth, w.body, "If-Match", stale+", "+tag), 200, "")
			f.expect(f.do(w.method, w.path, res.auth, w.body, "If-Match", "*"), 200, "")
			// The tag of the first write is stale now unless the second
			// changed nothing, which updated_at rules out.
			f.expect(f.do(w.method, w.path, res.auth, w.body, "If-Match", etag(t, ok)), 412, "precondition_failed")
			// Two header lines are one list.
			cur := etag(t, f.expect(f.do("GET", res.get, res.auth, nil), 200, ""))
			f.expect(f.send(w.method, w.path, res.auth, w.body, http.Header{"If-Match": {stale, cur}}), 200, "")
			// Malformed values are refused, never ignored.
			for _, bad := range []string{"abc", `"a",,`} {
				r := f.expect(f.send(w.method, w.path, res.auth, w.body, http.Header{"If-Match": {bad}}), 400, "validation_failed")
				if field(r, "if_match") == "" {
					t.Fatalf("%s %s: If-Match %q refused without naming the field: %s", w.method, w.path, bad, r.Raw)
				}
			}
		}
	}

	// Identity providers: If-Match needs one, If-None-Match: * needs none.
	f.expect(f.send("PUT", f.idpPath("google"), adminKey, M{"client_id": "a", "client_secret": "b"},
		http.Header{"If-Match": {"*"}}), 412, "precondition_failed")
	created := f.expect(f.send("PUT", f.idpPath("google"), adminKey, M{"client_id": "a", "client_secret": "b"},
		http.Header{"If-None-Match": {"*"}}), 200, "")
	f.expect(f.send("PUT", f.idpPath("google"), adminKey, M{"client_id": "a", "client_secret": "b"},
		http.Header{"If-None-Match": {"*"}}), 412, "precondition_failed")
	f.expect(f.send("PUT", f.idpPath("google"), adminKey, M{"enabled": false},
		http.Header{"If-Match": {`"AAAAAAAAAAAAAAAAAAAAAA"`}}), 412, "precondition_failed")
	upd := f.expect(f.send("PUT", f.idpPath("google"), adminKey, M{"enabled": false},
		http.Header{"If-Match": {etag(t, created)}}), 200, "")
	f.expect(f.send("PUT", f.idpPath("google"), adminKey, M{"enabled": true},
		http.Header{"If-Match": {etag(t, created)}}), 412, "precondition_failed")
	f.expect(f.send("PUT", f.idpPath("google"), adminKey, M{"enabled": true},
		http.Header{"If-Match": {etag(t, upd)}}), 200, "")
	r := f.expect(f.send("PUT", f.idpPath("github"), adminKey, M{"client_id": "a", "client_secret": "b"},
		http.Header{"If-None-Match": {`"x"`}}), 400, "validation_failed")
	if field(r, "if_none_match") == "" {
		t.Fatalf("If-None-Match other than * refused without naming the field: %s", r.Raw)
	}
}

// TestIdentityProviderListCarriesTags: the list is REST's only read of an
// identity provider, so each item carries the tag its PUT answers, and that
// tag works as If-Match.
func TestIdentityProviderListCarriesTags(t *testing.T) {
	f := newConditionalFixture(t)
	list := func() map[string]string {
		t.Helper()
		r := f.expect(f.do("GET", "/api/v1/tenants/"+f.tenantID+"/identity-providers", adminKey, nil), 200, "")
		var items []map[string]any
		if err := json.Unmarshal(r.Body.Data, &items); err != nil {
			t.Fatal(err)
		}
		tags := map[string]string{}
		for _, it := range items {
			tag, _ := it["etag"].(string)
			if !tagRe.MatchString(tag) {
				t.Fatalf("list item without a strong etag: %s", r.Raw)
			}
			tags[it["provider"].(string)] = tag
		}
		return tags
	}
	google, github := etag(t, f.configure("google", true)), etag(t, f.configure("github", false))
	if got := list(); got["google"] != google || got["github"] != github {
		t.Fatalf("list tags %v, PUT tags google %s github %s", got, google, github)
	}
	upd := f.expect(f.send("PUT", f.idpPath("google"), adminKey, M{"enabled": false},
		http.Header{"If-Match": {list()["google"]}}), 200, "")
	if got := list(); got["google"] != etag(t, upd) || got["github"] != github {
		t.Fatalf("after an update the list has %v, the PUT answered %s", got, etag(t, upd))
	}
	f.expect(f.send("PUT", f.idpPath("google"), adminKey, M{"enabled": true},
		http.Header{"If-Match": {google}}), 412, "precondition_failed")
}

// TestIfMatchWeakTagRefused: a weak tag never satisfies If-Match, even when
// its opaque part is the current tag.
func TestIfMatchWeakTagRefused(t *testing.T) {
	f := newConditionalFixture(t)
	for _, res := range f.all {
		for _, w := range res.writes {
			tag := etag(t, f.expect(f.do("GET", res.get, res.auth, nil), 200, ""))
			f.expect(f.do(w.method, w.path, res.auth, w.body, "If-Match", "W/"+tag), 412, "precondition_failed")
			f.expect(f.do(w.method, w.path, res.auth, w.body, "If-Match", tag), 200, "")
		}
	}
	created := etag(t, f.configure("google", true))
	f.expect(f.send("PUT", f.idpPath("google"), adminKey, M{"enabled": false},
		http.Header{"If-Match": {"W/" + created}}), 412, "precondition_failed")
}

// TestEmptyConditionalHeadersRefused: a header that is sent but empty is
// refused; it never means "no condition".
func TestEmptyConditionalHeadersRefused(t *testing.T) {
	f := newConditionalFixture(t)
	for _, res := range f.all {
		for _, w := range res.writes {
			for _, v := range []string{"", " "} {
				r := f.expect(f.send(w.method, w.path, res.auth, w.body, http.Header{"If-Match": {v}}), 400, "validation_failed")
				if field(r, "if_match") == "" {
					t.Fatalf("%s %s: empty If-Match refused without naming the field: %s", w.method, w.path, r.Raw)
				}
			}
		}
		r := f.expect(f.send("GET", res.get, res.auth, nil, http.Header{"If-None-Match": {""}}), 400, "validation_failed")
		if field(r, "if_none_match") == "" {
			t.Fatalf("GET %s: empty If-None-Match refused without naming the field: %s", res.get, r.Raw)
		}
	}
	r := f.expect(f.send("PUT", f.idpPath("google"), adminKey, M{"client_id": "a", "client_secret": "b"},
		http.Header{"If-None-Match": {""}}), 400, "validation_failed")
	if field(r, "if_none_match") == "" {
		t.Fatalf("empty If-None-Match on PUT refused without naming the field: %s", r.Raw)
	}
	for _, v := range [][]string{{""}, {" "}, {"a", "b"}} {
		r := f.expect(f.send("POST", "/api/v1/tenants/"+f.tenantID+"/roles", adminKey, M{"name": "x"},
			http.Header{"Idempotency-Key": v}), 400, "validation_failed")
		if field(r, "idempotency_key") == "" {
			t.Fatalf("Idempotency-Key %q refused without naming the field: %s", v, r.Raw)
		}
	}
	// Nothing was created by any of them.
	list := f.expect(f.do("GET", "/api/v1/tenants/"+f.tenantID+"/roles", adminKey, nil), 200, "")
	if strings.Contains(list.Raw, `"name":"x"`) {
		t.Fatal("a create with a refused Idempotency-Key ran")
	}
}

func TestPreconditionOnUnsupportedRoute(t *testing.T) {
	f := newConditionalFixture(t)
	tp := "/api/v1/tenants/" + f.tenantID
	appPath := tp + "/applications/" + f.appID("web")
	cases := []struct {
		method, path, auth string
		body               any
	}{
		{"DELETE", tp + "/roles/" + f.roleID, adminKey, nil},
		{"DELETE", appPath, adminKey, nil},
		{"POST", appPath + "/rotate-secret", adminKey, nil},
		{"POST", tp + "/users/" + f.userID + "/unlock", adminKey, nil},
		{"POST", tp + "/roles", adminKey, M{"name": "other"}},
		{"GET", tp + "/roles", adminKey, nil},
		{"GET", "/api/v1/tenants", adminKey, nil},
		{"GET", tp + "/identity-providers", adminKey, nil},
		{"POST", tp + "/groups", adminKey, M{"name": "other"}},
		{"DELETE", f.groupPath, adminKey, nil},
		{"POST", tp + "/user-fields", adminKey, M{"name": "other", "label": "Other", "type": "string"}},
		{"GET", tp + "/user-fields", adminKey, nil},
		{"DELETE", f.fieldPath, adminKey, nil},
		{"POST", tp + "/invitations", adminKey, M{"email": "new@example.com"}},
		{"GET", tp + "/invitations", adminKey, nil},
		{"GET", tp + "/invitations/x", adminKey, nil},
		{"POST", tp + "/invitations/x/resend", adminKey, M{}},
		{"DELETE", tp + "/invitations/x", adminKey, nil},
		{"PUT", f.groupPath + "/roles/" + f.roleID, adminKey, nil},
		{"PUT", f.groupPath + "/members/" + f.userID, adminKey, nil},
		{"POST", "/api/v1/users/me/password", f.access, M{"current_password": password, "new_password": password + "!"}},
	}
	for _, c := range cases {
		for _, hdr := range []string{"If-Match", "If-None-Match"} {
			for _, v := range []string{"*", `"AAAAAAAAAAAAAAAAAAAAAA"`, ""} {
				f.expect(f.send(c.method, c.path, c.auth, c.body, http.Header{hdr: {v}}), 400, "precondition_not_supported")
			}
		}
	}
	// If-Match on a read, If-None-Match on an update: refused as well.
	f.expect(f.do("GET", tp+"/roles/"+f.roleID, adminKey, nil, "If-Match", "*"), 400, "precondition_not_supported")
	f.expect(f.do("PATCH", tp+"/roles/"+f.roleID, adminKey, M{"description": "d"}, "If-None-Match", "*"), 400, "precondition_not_supported")
	// None of them took effect.
	f.expect(f.do("GET", tp+"/roles/"+f.roleID, adminKey, nil), 200, "")
	f.expect(f.do("GET", appPath, adminKey, nil), 200, "")
	if r := f.expect(f.do("GET", tp+"/roles/"+f.roleID, adminKey, nil), 200, ""); r.get(t, "description") == "d" {
		t.Fatal("a refused update ran")
	}
	// Without the headers the same routes work as before.
	f.expect(f.do("DELETE", tp+"/roles/"+f.roleID, adminKey, nil), 204, "")
}

func TestIdempotencyKeyOverHTTP(t *testing.T) {
	f := newConditionalFixture(t)
	tp := "/api/v1/tenants/" + f.tenantID
	creates := []struct {
		path string
		body M
		tag  bool
	}{
		{"/api/v1/tenants", M{"slug": "beta", "name": "Beta"}, true},
		{tp + "/applications", M{"name": "backend", "type": "confidential"}, true},
		{tp + "/users", M{"email": "bob@example.com", "password": password}, true},
		{tp + "/permissions", M{"name": "docs:read"}, false},
		{tp + "/roles", M{"name": "viewer"}, true},
		{tp + "/user-fields", M{"name": "badge", "label": "Badge", "type": "integer"}, true},
	}
	for _, c := range creates {
		key := hdr("Idempotency-Key", "key-"+c.path)
		first := f.expect(f.send("POST", c.path, adminKey, c.body, key), 201, "")
		if first.Header.Get("Idempotent-Replayed") != "" {
			t.Fatalf("POST %s: a first create says it was replayed", c.path)
		}
		again := f.expect(f.send("POST", c.path, adminKey, c.body, key), 201, "")
		if again.Header.Get("Idempotent-Replayed") != "true" || again.get(t, "id") != first.get(t, "id") {
			t.Fatalf("POST %s replay: header %q, id %s, want true and %s", c.path,
				again.Header.Get("Idempotent-Replayed"), again.get(t, "id"), first.get(t, "id"))
		}
		if c.tag && etag(t, again) != etag(t, first) {
			t.Fatalf("POST %s replay: ETag %s, first %s", c.path, etag(t, again), etag(t, first))
		}
		if !c.tag && (first.Header.Get("ETag") != "" || again.Header.Get("ETag") != "") {
			t.Fatalf("POST %s has an ETag", c.path)
		}
		if c.path == tp+"/applications" {
			if first.get(t, "client_secret") == "" || again.get(t, "client_secret") != "" {
				t.Fatal("the secret must be in the first response only")
			}
		}
		// The same key with other input is refused.
		other := M{}
		for k, v := range c.body {
			other[k] = v
		}
		other["name"] = "Other name"
		f.expect(f.send("POST", c.path, adminKey, other, key), 422, "idempotency_key_reused")
	}

	// A key another request still holds: 409. The record the server would
	// reserve for the root caller and this key is put in place first.
	key := "in-flight"
	sum := sha256.Sum256([]byte("root\x00admin-key\x00" + f.tenantID + "\x00role.create\x00" + key))
	now := f.env.Clock.Now()
	if _, err := f.env.Store.ReserveIdempotencyKey(t.Context(), &domain.IdempotencyRecord{
		ID: hex.EncodeToString(sum[:]), Fingerprint: "x", State: domain.IdempotencyPending, Token: "t",
		LeaseUntil: now.Add(time.Minute), CreatedAt: now, ExpiresAt: now.Add(24 * time.Hour),
	}, now); err != nil {
		t.Fatal(err)
	}
	r := f.expect(f.send("POST", tp+"/roles", adminKey, M{"name": "busy"}, hdr("Idempotency-Key", key)), 409, "idempotency_key_in_use")
	if r.Header.Get("Idempotent-Replayed") != "" || r.Header.Get("ETag") != "" {
		t.Fatalf("a 409 carries %v", r.Header)
	}
	// A malformed key is refused by the service.
	r = f.expect(f.send("POST", tp+"/roles", adminKey, M{"name": "x"}, hdr("Idempotency-Key", "has space")), 400, "validation_failed")
	if field(r, "idempotency_key") == "" {
		t.Fatalf("a bad key refused without naming the field: %s", r.Raw)
	}
}

func hdr(k, v string) http.Header { return http.Header{k: {v}} }

func TestIdempotencyKeyOnUnsupportedRoute(t *testing.T) {
	f := newConditionalFixture(t)
	tp := "/api/v1/tenants/" + f.tenantID
	cases := []struct {
		method, path, auth string
		body               any
	}{
		{"PATCH", tp + "/roles/" + f.roleID, adminKey, M{"description": "d"}},
		{"POST", tp + "/groups", adminKey, M{"name": "other"}},
		{"DELETE", tp + "/roles/" + f.roleID, adminKey, nil},
		{"POST", tp + "/applications/" + f.appID("web") + "/rotate-secret", adminKey, nil},
		{"PATCH", f.fieldPath, adminKey, M{"label": "x"}},
		{"PUT", f.idpPath("google"), adminKey, M{"client_id": "a", "client_secret": "b"}},
		{"GET", tp + "/roles", adminKey, nil},
		{"POST", "/api/v1/auth/register", f.client, M{"email": "c@example.com", "password": password}},
	}
	for _, c := range cases {
		auth := c.auth
		var r response
		if strings.Contains(auth, ":") {
			r = f.do(c.method, c.path, auth, c.body, "Idempotency-Key", "k1")
		} else {
			r = f.send(c.method, c.path, auth, c.body, hdr("Idempotency-Key", "k1"))
		}
		f.expect(r, 400, "validation_failed")
		if field(r, "idempotency_key") != "not supported on this route" {
			t.Fatalf("%s %s: %s", c.method, c.path, r.Raw)
		}
	}
	// Nothing ran.
	if r := f.expect(f.do("GET", tp+"/roles/"+f.roleID, adminKey, nil), 200, ""); r.get(t, "description") == "d" {
		t.Fatal("a refused update ran")
	}
}

func TestCORSAllowsConditionalHeaders(t *testing.T) {
	h := newHarness(t, nil)
	origin := "https://console.test"
	pre := h.do("OPTIONS", "/api/v1/tenants/x", "", nil, "Origin", origin, "Access-Control-Request-Method", "PATCH",
		"Access-Control-Request-Headers", "if-match, idempotency-key")
	if pre.Status != 204 {
		t.Fatalf("preflight: %d %s", pre.Status, pre.Raw)
	}
	allow := strings.Split(pre.Header.Get("Access-Control-Allow-Headers"), ", ")
	for _, want := range []string{"Authorization", "Content-Type", "X-Request-ID", "If-Match", "If-None-Match", "Idempotency-Key"} {
		if !contains(allow, want) {
			t.Fatalf("Access-Control-Allow-Headers %q lacks %s", pre.Header.Get("Access-Control-Allow-Headers"), want)
		}
	}
	r := h.expect(h.do("GET", "/livez", "", nil, "Origin", origin), 200, "")
	expose := strings.Split(r.Header.Get("Access-Control-Expose-Headers"), ", ")
	for _, want := range []string{"X-Request-ID", "Retry-After", "ETag", "Idempotent-Replayed"} {
		if !contains(expose, want) {
			t.Fatalf("Access-Control-Expose-Headers %q lacks %s", r.Header.Get("Access-Control-Expose-Headers"), want)
		}
	}
	// A preflight is answered whatever conditional headers it carries.
	pre = h.do("OPTIONS", "/api/v1/tenants", "", nil, "Origin", origin, "Access-Control-Request-Method", "POST",
		"If-Match", "*", "Idempotency-Key", "")
	if pre.Status != 204 {
		t.Fatalf("preflight with conditional headers: %d %s", pre.Status, pre.Raw)
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// TestConditionalHeadersIgnoredOutsideAPI: the refusal covers /api/v1 only.
// Discovery, health and mounted handlers ignore the headers, as before.
func TestConditionalHeadersIgnoredOutsideAPI(t *testing.T) {
	env := testutil.NewEnv(t, memory.New(), nil)
	api := httpapi.New(env.Svc, httpapi.Config{AdminKey: adminKey, Version: "test"}, testutil.Logger())
	api.Mount("POST /graphql", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	h := &harness{t: t, env: env, srv: httptest.NewServer(api)}
	t.Cleanup(h.srv.Close)
	for _, hd := range []http.Header{{"If-Match": {"*"}}, {"If-None-Match": {""}}, {"Idempotency-Key": {"k"}}} {
		if r := h.send("POST", "/graphql", "", M{"query": "{ __typename }"}, hd); r.Status != http.StatusOK {
			t.Fatalf("POST /graphql with %v: %d %s", hd, r.Status, r.Raw)
		}
	}
	for _, path := range []string{"/.well-known/jwks.json", "/.well-known/openid-configuration", "/livez", "/readyz"} {
		for _, hd := range []http.Header{
			{"If-None-Match": {`"AAAAAAAAAAAAAAAAAAAAAA"`}}, {"If-None-Match": {"*"}},
			{"If-Match": {"*"}}, {"If-Match": {""}}, {"Idempotency-Key": {"k"}},
		} {
			if r := h.send("GET", path, "", nil, hd); r.Status != http.StatusOK {
				t.Fatalf("GET %s with %v: %d %s", path, hd, r.Status, r.Raw)
			}
		}
	}
}
