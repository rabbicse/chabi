package main

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/rabbicse/chabi/examples/admin-console/api/chabi"
)

const tenantPath = "/api/v1/tenants/" + testTenant

// Every allow-listed route reaches exactly one Chabi method and path under the
// session's tenant, with only its own query parameters and the body as sent.
func TestAllowListRoutes(t *testing.T) {
	cases := []struct {
		method, target, body string
		chabiMethod, path    string
		query                string // encoded, sorted
		forwardsBody         bool
	}{
		{"GET", "/bff/users?email=ada&status=active&cursor=c1&limit=50&offset=3&x=1", "", "GET", "/users", "cursor=c1&email=ada&limit=50&status=active", false},
		{"GET", "/bff/users", "", "GET", "/users", "", false},
		{"POST", "/bff/users", `{"email":"b@example.com","password":"pw-123456","name":"B","email_verified":true}`, "POST", "/users", "", true},
		{"GET", "/bff/users/u1", "", "GET", "/users/u1", "", false},
		{"PATCH", "/bff/users/u1", `{"status":"disabled"}`, "PATCH", "/users/u1", "", true},
		{"POST", "/bff/users/u1/unlock", `{}`, "POST", "/users/u1/unlock", "", false},
		{"DELETE", "/bff/users/u1/mfa", "", "DELETE", "/users/u1/mfa", "", false},
		{"GET", "/bff/users/u1/roles", "", "GET", "/users/u1/roles", "", false},
		{"PUT", "/bff/users/u1/roles/r1", "", "PUT", "/users/u1/roles/r1", "", false},
		{"DELETE", "/bff/users/u1/roles/r1", "", "DELETE", "/users/u1/roles/r1", "", false},
		{"GET", "/bff/users/u1/effective-permissions", "", "GET", "/users/u1/effective-permissions", "", false},
		{"GET", "/bff/users/u1/sessions?cursor=c2&user_id=u9", "", "GET", "/sessions", "cursor=c2&user_id=u1", false},
		{"DELETE", "/bff/sessions/s1", "", "DELETE", "/sessions/s1", "", false},
		{"GET", "/bff/roles?cursor=c3", "", "GET", "/roles", "cursor=c3", false},
		{"POST", "/bff/roles", `{"name":"editor","permissions":["notes:read"]}`, "POST", "/roles", "", true},
		{"GET", "/bff/roles/r1", "", "GET", "/roles/r1", "", false},
		{"PATCH", "/bff/roles/r1", `{"name":"writer"}`, "PATCH", "/roles/r1", "", true},
		{"DELETE", "/bff/roles/r1", "", "DELETE", "/roles/r1", "", false},
		{"PUT", "/bff/roles/r1/permissions", `{"permissions":["notes:read"]}`, "PUT", "/roles/r1/permissions", "", true},
		{"GET", "/bff/permissions", "", "GET", "/permissions", "", false},
		{"POST", "/bff/permissions", `{"name":"notes:read"}`, "POST", "/permissions", "", true},
		{"DELETE", "/bff/permissions/p1", "", "DELETE", "/permissions/p1", "", false},
		{"GET", "/bff/applications?limit=10", "", "GET", "/applications", "limit=10", false},
		{"POST", "/bff/applications", `{"name":"web","type":"public","allowed_origins":["http://localhost:5173"]}`, "POST", "/applications", "", true},
		{"GET", "/bff/applications/a1", "", "GET", "/applications/a1", "", false},
		{"GET", "/bff/audit-events?type=user.login.failed&actor_id=u1&cursor=c4", "", "GET", "/audit-events", "actor_id=u1&cursor=c4&type=user.login.failed", false},
	}
	for _, tc := range cases {
		t.Run(tc.method+" "+tc.target, func(t *testing.T) {
			h := newHarness(t, nil)
			h.fake.manage = func(access string, r chabi.ManageRequest) (chabi.ManageResponse, error) {
				if access != h.freshSession().AccessToken {
					t.Errorf("access token %q is not the session's", access)
				}
				if r.Method == "DELETE" || r.Method == "PUT" && r.Body == nil || strings.HasSuffix(r.Path, "/unlock") {
					return answer(204, "")
				}
				return answer(200, `{"data":{"id":"x"},"meta":{"request_id":"q"}}`)
			}
			w := h.post(tc.method, tc.target, tc.body, h.sessionCookie(h.freshSession()))
			if w.Code != 200 && w.Code != 204 {
				t.Fatalf("%d %s", w.Code, w.Body)
			}
			calls := h.fake.manageCalls()
			if len(calls) != 1 {
				t.Fatalf("%d Chabi calls, want 1", len(calls))
			}
			c := calls[0]
			if c.Method != tc.chabiMethod || c.Path != tenantPath+tc.path {
				t.Errorf("Chabi got %s %s, want %s %s", c.Method, c.Path, tc.chabiMethod, tenantPath+tc.path)
			}
			if got := c.Query.Encode(); got != tc.query {
				t.Errorf("query %q, want %q", got, tc.query)
			}
			if tc.forwardsBody {
				var got, want map[string]any
				json.Unmarshal(c.Body, &got)
				json.Unmarshal([]byte(tc.body), &want)
				gb, _ := json.Marshal(got)
				wb, _ := json.Marshal(want)
				if string(gb) != string(wb) {
					t.Errorf("body %s, want %s", c.Body, tc.body)
				}
			} else if c.Body != nil {
				t.Errorf("a body was forwarded: %s", c.Body)
			}
			if w.Code == 200 && !strings.Contains(w.Body.String(), `"meta":{"request_id":"q"}`) {
				t.Errorf("data/meta not passed through: %s", w.Body)
			}
			if w.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("Cache-Control %q", w.Header().Get("Cache-Control"))
			}
		})
	}
}

// The tenant comes from introspection at sign-in; a tenant_id in the query,
// the body or a path never reaches Chabi.
func TestTenantFromIntrospectionOnly(t *testing.T) {
	h := newHarness(t, nil)
	h.fake.login = func(e, p string) (chabi.Tokens, error) { return h.tokens(), nil }
	w := h.post("POST", "/bff/signin", `{"email":"ada@example.com","password":"pw","tenant_id":"t2"}`)
	if w.Code != 200 {
		t.Fatalf("sign-in %d %s", w.Code, w.Body)
	}
	cookie := "Cookie: " + h.app.cookies.name + "=" + setCookies(w)[h.app.cookies.name].Value
	h.fake.manage = func(string, chabi.ManageRequest) (chabi.ManageResponse, error) {
		return answer(200, `{"data":{"id":"x","client_id":"other"},"meta":{}}`)
	}
	for _, r := range []struct{ method, target, body string }{
		{"GET", "/bff/users?tenant_id=t2", ""},
		{"GET", "/bff/users?email=a&tenant_id=t2&tenant_id=t3", ""},
		{"POST", "/bff/users", `{"email":"b@example.com","password":"pw-123456","tenant_id":"t2"}`},
		{"PATCH", "/bff/users/u1?tenant_id=t2", `{"name":"B","tenant_id":"t2"}`},
		{"POST", "/bff/roles", `{"name":"x","tenant_id":"t2"}`},
		{"PATCH", "/bff/applications/a1", `{"name":"y","tenant_id":"t2"}`},
		{"GET", "/bff/audit-events?tenant_id=t2", ""},
		{"GET", "/bff/users/u1/sessions?tenant_id=t2", ""},
	} {
		w := h.post(r.method, r.target, r.body, cookie)
		if w.Code != 200 {
			t.Errorf("%s %s: %d %s", r.method, r.target, w.Code, w.Body)
		}
	}
	// Forged tenant paths are not routes.
	for _, target := range []string{"/bff/tenants/t2/users", "/bff/t2/users", "/bff/users/t2/../u1"} {
		if w := h.post("GET", target, "", cookie); !refusedStatus(w.Code) {
			t.Errorf("GET %s: %d %s", target, w.Code, w.Body)
		}
	}
	calls := h.fake.manageCalls()
	if len(calls) < 8 {
		t.Fatalf("only %d calls", len(calls))
	}
	for _, c := range calls {
		if !strings.HasPrefix(c.Path, tenantPath+"/") {
			t.Errorf("%s %s: not under the introspected tenant", c.Method, c.Path)
		}
		if strings.Contains(c.Path+c.Query.Encode()+string(c.Body), "t2") || c.Query.Has("tenant_id") {
			t.Errorf("%s %s?%s %s: the browser's tenant reached Chabi", c.Method, c.Path, c.Query.Encode(), c.Body)
		}
	}
}

// A path or method outside the allow-list is answered 404 or 405 (or the HTTP
// server's 400 for a malformed target) and never reaches Chabi.
func TestAllowListRefusesOthers(t *testing.T) {
	h := newHarness(t, nil)
	h.fake.manage = func(_ string, r chabi.ManageRequest) (chabi.ManageResponse, error) {
		t.Errorf("Chabi was called: %s %s", r.Method, r.Path)
		return answer(200, `{"data":{}}`)
	}
	cookie := h.sessionCookie(h.freshSession())
	for _, r := range []struct{ method, target string }{
		{"GET", "/bff/tenants"}, {"POST", "/bff/tenants"}, {"DELETE", "/bff/tenants"},
		{"GET", "/bff/tenants/t1"}, {"PATCH", "/bff/tenants/t1"}, {"DELETE", "/bff/tenants/t1"},
		{"POST", "/bff/applications/a1/rotate-secret"}, {"DELETE", "/bff/applications/a1"},
		{"PUT", "/bff/applications/a1"}, {"GET", "/bff/applications/a1/sso"}, {"PUT", "/bff/applications/a1/sso"},
		{"GET", "/bff/sso-application"}, {"GET", "/bff/identity-providers"}, {"PUT", "/bff/identity-providers/google"},
		{"DELETE", "/bff/users/u1"}, {"PUT", "/bff/users/u1"}, {"POST", "/bff/users/u1/mfa"},
		{"GET", "/bff/users/u1/devices"}, {"GET", "/bff/users/u1/passkeys"}, {"DELETE", "/bff/users/u1/sso-sessions"},
		{"PATCH", "/bff/permissions/p1"}, {"GET", "/bff/permissions/p1"}, {"GET", "/bff/sessions"},
		{"GET", "/bff/sessions/s1"}, {"POST", "/bff/roles/r1/permissions"}, {"GET", "/bff/audit-events/e1"},
		{"GET", "/bff/api/v1/tenants/t1/users"}, {"GET", "/bff/v1/tenants/t1/users"},
		{"GET", "/bff/../api/v1/tenants"}, {"GET", "/bff/users/../../api/v1/tenants"},
		{"GET", "/bff/%2e%2e/api/v1/tenants"}, {"GET", "/bff/users/%2e%2e"}, {"GET", "/bff/users/..%2f..%2ftenants"},
		{"GET", "/bff/users/u1%2froles"}, {"GET", "/bff/users/."}, {"GET", "/bff/users/a.b"}, {"GET", "/bff/users/a%20b"},
		{"GET", "/bff/users/" + strings.Repeat("a", 65)}, {"GET", "/bff/users//roles"}, {"GET", "/BFF/users"},
		{"GET", "/bff/users;x"}, {"GET", "/bff;x/users"}, {"GET", "/api/v1/tenants/t1/users"},
		{"DELETE", "/bff/users/a_b/roles/r1"}, {"DELETE", "/bff/sessions/a.b"},
	} {
		w := h.post(r.method, r.target, `{}`, cookie)
		if w.Code != 404 && w.Code != 405 && w.Code != 400 {
			t.Errorf("%s %s: %d %s, want 404 or 405", r.method, r.target, w.Code, w.Body)
		}
	}
	if n := h.fake.n("Manage"); n != 0 {
		t.Errorf("%d calls reached Chabi", n)
	}
}

// The console's own application cannot be changed from the console.
func TestConsoleAppReadOnly(t *testing.T) {
	h := newHarness(t, nil)
	h.fake.manage = func(_ string, r chabi.ManageRequest) (chabi.ManageResponse, error) {
		if r.Method != "GET" {
			t.Errorf("Chabi got %s %s", r.Method, r.Path)
		}
		return answer(200, `{"data":{"id":"a-console","client_id":"`+testClientID+`","type":"confidential"},"meta":{}}`)
	}
	cookie := h.sessionCookie(h.freshSession())
	w := h.post("PATCH", "/bff/applications/a-console", `{"status":"disabled"}`, cookie)
	if w.Code != 403 || errorCode(t, w) != "read_only" {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if calls := h.fake.manageCalls(); len(calls) != 1 || calls[0].Path != tenantPath+"/applications/a-console" {
		t.Errorf("calls %+v", calls)
	}
	// It can still be read.
	if w := h.do("GET", "/bff/applications/a-console", "", cookie); w.Code != 200 {
		t.Errorf("GET: %d %s", w.Code, w.Body)
	}

	// Another application is looked up, then changed.
	h = newHarness(t, nil)
	h.fake.manage = func(_ string, r chabi.ManageRequest) (chabi.ManageResponse, error) {
		return answer(200, `{"data":{"id":"a2","client_id":"someone-else"},"meta":{}}`)
	}
	w = h.post("PATCH", "/bff/applications/a2", `{"name":"y"}`, h.sessionCookie(h.freshSession()), `If-Match: "e1"`)
	calls := h.fake.manageCalls()
	if w.Code != 200 || len(calls) != 2 || calls[1].Method != "PATCH" || calls[1].IfMatch != `"e1"` {
		t.Fatalf("%d %s %+v", w.Code, w.Body, calls)
	}
	// A failed lookup answers Chabi's error and changes nothing.
	h = newHarness(t, nil)
	h.fake.manage = func(_ string, r chabi.ManageRequest) (chabi.ManageResponse, error) {
		if r.Method != "GET" {
			t.Errorf("Chabi got %s", r.Method)
		}
		return chabi.ManageResponse{}, chabi.FromChabi("not_found", "x", nil)
	}
	if w := h.post("PATCH", "/bff/applications/a3", `{"name":"y"}`, h.sessionCookie(h.freshSession())); w.Code != 404 {
		t.Errorf("unknown application: %d %s", w.Code, w.Body)
	}
}

// No member named client_secret or secret (or ending in _secret) ever reaches
// the browser, at any depth.
func TestNoSecretInResponses(t *testing.T) {
	h := newHarness(t, nil)
	h.fake.manage = func(string, chabi.ManageRequest) (chabi.ManageResponse, error) {
		return answer(201, `{"data":{"id":"a1","client_id":"c1","client_secret":"chs_SECRET1","secret":"SECRET2",`+
			`"nested":{"sign_in_client_secret":"SECRET3","list":[{"secret":"SECRET4","ok":1}]},"name":"web"},`+
			`"meta":{"request_id":"q"}}`)
	}
	cookie := h.sessionCookie(h.freshSession())
	for _, r := range []struct{ method, target, body string }{
		{"POST", "/bff/applications", `{"name":"web","type":"public"}`},
		{"GET", "/bff/applications/a1", ""},
		{"GET", "/bff/applications", ""},
		{"GET", "/bff/users/u1", ""},
	} {
		w := h.post(r.method, r.target, r.body, cookie)
		if w.Code != 201 {
			t.Fatalf("%s %s: %d %s", r.method, r.target, w.Code, w.Body)
		}
		body := w.Body.String()
		for _, s := range []string{"SECRET", "chs_", "secret"} {
			if strings.Contains(body, s) {
				t.Errorf("%s %s: %q in %s", r.method, r.target, s, body)
			}
		}
		for _, s := range []string{`"client_id":"c1"`, `"name":"web"`, `"ok":1`, `"request_id":"q"`} {
			if !strings.Contains(body, s) {
				t.Errorf("%s %s: %s missing from %s", r.method, r.target, s, body)
			}
		}
	}
}

// Only public applications can be created: a confidential one would have a
// secret, which never reaches the browser.
func TestCreateApplicationPublicOnly(t *testing.T) {
	h := newHarness(t, nil)
	h.fake.manage = func(_ string, r chabi.ManageRequest) (chabi.ManageResponse, error) {
		return answer(201, `{"data":{"id":"a1","type":"public"},"meta":{}}`)
	}
	cookie := h.sessionCookie(h.freshSession())
	for _, body := range []string{`{"name":"x"}`, `{"name":"x","type":"confidential"}`, `{"name":"x","type":"Public"}`,
		`{"name":"x","type":null}`, `{"name":"x","type":1}`, `{"name":"x","type":"public","type":"confidential"}`} {
		w := h.post("POST", "/bff/applications", body, cookie)
		if w.Code != 400 || errorCode(t, w) != "validation_failed" || !strings.Contains(w.Body.String(), `"type"`) {
			t.Errorf("%s: %d %s", body, w.Code, w.Body)
		}
	}
	if n := h.fake.n("Manage"); n != 0 {
		t.Errorf("%d refused creates reached Chabi", n)
	}
	if w := h.post("POST", "/bff/applications", `{"name":"x","type":"public"}`, cookie); w.Code != 201 {
		t.Errorf("public: %d %s", w.Code, w.Body)
	}
}

func TestManageErrorsAndHeaders(t *testing.T) {
	h := newHarness(t, nil)
	cookie := h.sessionCookie(h.freshSession())
	for _, tc := range []struct {
		err    error
		status int
		code   string
	}{
		{chabi.FromChabi("not_found", "x", nil), 404, "not_found"},
		{chabi.FromChabi("reserved", "x", nil), 403, "reserved"},
		{chabi.FromChabi("precondition_failed", "x", nil), 412, "precondition_failed"},
		{chabi.FromChabi("name_taken", "x", nil), 409, "name_taken"},
		{chabi.FromChabi("validation_failed", "x", map[string]string{"name": "bad"}), 400, "validation_failed"},
		{chabi.Unavailable(), 503, "chabi_unavailable"},
	} {
		h.fake.manage = func(string, chabi.ManageRequest) (chabi.ManageResponse, error) { return chabi.ManageResponse{}, tc.err }
		w := h.post("PATCH", "/bff/roles/r1", `{"name":"x"}`, cookie)
		if w.Code != tc.status || errorCode(t, w) != tc.code || len(w.Header().Values("Set-Cookie")) != 0 {
			t.Errorf("%s: %d %s", tc.code, w.Code, w.Body)
		}
	}
	// invalid_token from Chabi ends the browser session.
	h.fake.manage = func(string, chabi.ManageRequest) (chabi.ManageResponse, error) {
		return chabi.ManageResponse{}, chabi.FromChabi("invalid_token", "x", nil)
	}
	w := h.do("GET", "/bff/roles", "", cookie)
	if c := setCookies(w)[h.app.cookies.name]; w.Code != 401 || c == nil || c.MaxAge >= 0 {
		t.Errorf("invalid_token: %d, cookie %v", w.Code, c)
	}

	// If-Match and Idempotency-Key go to Chabi, the ETag comes back.
	h.fake.manage = func(string, chabi.ManageRequest) (chabi.ManageResponse, error) {
		return chabi.ManageResponse{Status: 200, Body: []byte(`{"data":{}}`), ETag: `"e2"`}, nil
	}
	w = h.post("PATCH", "/bff/users/u1", `{"name":"x"}`, cookie, `If-Match: "e1"`)
	if w.Code != 200 || w.Header().Get("ETag") != `"e2"` {
		t.Errorf("ETag %q (%d)", w.Header().Get("ETag"), w.Code)
	}
	w = h.post("POST", "/bff/users", `{"email":"b@example.com","password":"pw-123456"}`, cookie, "Idempotency-Key: k-1")
	calls := h.fake.manageCalls()
	if n := len(calls); n < 2 || calls[n-2].IfMatch != `"e1"` || calls[n-1].IdempotencyKey != "k-1" {
		t.Errorf("headers not forwarded: %+v", calls)
	}
	// A header Chabi would refuse to send is refused here.
	before := h.fake.n("Manage")
	if w := h.post("PATCH", "/bff/users/u1", `{}`, cookie, "If-Match: "+strings.Repeat("x", 300)); w.Code != 400 {
		t.Errorf("long If-Match: %d", w.Code)
	}
	if h.fake.n("Manage") != before {
		t.Error("a bad header reached Chabi")
	}
}

func TestManageBodies(t *testing.T) {
	h := newHarness(t, nil)
	h.fake.manage = func(string, chabi.ManageRequest) (chabi.ManageResponse, error) { return answer(200, `{"data":{}}`) }
	cookie := h.sessionCookie(h.freshSession())
	for _, tc := range []struct {
		body, code string
		status     int
	}{
		{``, "invalid_json", 400},
		{`[]`, "invalid_json", 400},
		{`null`, "invalid_json", 400},
		{`{"name":`, "invalid_json", 400},
		{`{"name":"` + strings.Repeat("a", 16<<10) + `"}`, "payload_too_large", 413},
	} {
		w := h.post("POST", "/bff/roles", tc.body, cookie)
		if w.Code != tc.status || errorCode(t, w) != tc.code {
			t.Errorf("%.20s: %d %s", tc.body, w.Code, w.Body)
		}
	}
	if n := h.fake.n("Manage"); n != 0 {
		t.Errorf("%d bad bodies reached Chabi", n)
	}
	// Query values are passed encoded, not spliced.
	h.post("GET", "/bff/users?email="+url.QueryEscape("a&status=disabled"), "", cookie)
	if c := h.fake.manageCalls()[0]; c.Query.Get("email") != "a&status=disabled" || c.Query.Has("status") {
		t.Errorf("query %v", c.Query)
	}
}

// Ending the console's own session from the console signs it out.
func TestRevokeOwnSessionClearsTheCookie(t *testing.T) {
	h := newHarness(t, nil)
	h.fake.manage = func(string, chabi.ManageRequest) (chabi.ManageResponse, error) { return answer(204, "") }
	cookie := h.sessionCookie(h.freshSession())
	if w := h.post("DELETE", "/bff/sessions/sid-other", "", cookie); w.Code != 204 || len(w.Header().Values("Set-Cookie")) != 0 {
		t.Errorf("other session: %d %v", w.Code, w.Header().Values("Set-Cookie"))
	}
	w := h.post("DELETE", "/bff/sessions/sid-ada", "", cookie)
	if c := setCookies(w)[h.app.cookies.name]; w.Code != 204 || c == nil || c.MaxAge >= 0 {
		t.Errorf("own session: %d, cookie not cleared", w.Code)
	}
}
