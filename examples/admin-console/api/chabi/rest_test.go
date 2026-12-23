package chabi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// seen is one request the fake Chabi received.
type seen struct {
	Method, Path, Query string
	Auth, UA, XFF       string
	Cookie, Origin      string
	Body                map[string]any
}

// fakeChabi answers each path with a fixed status and body and records
// what it received.
type fakeChabi struct {
	t       *testing.T
	mu      sync.Mutex
	got     []seen
	answers map[string]func(w http.ResponseWriter)
}

func newFake(t *testing.T, answers map[string]func(w http.ResponseWriter)) (*fakeChabi, *REST) {
	f := &fakeChabi{t: t, answers: answers}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, NewREST(srv.URL, "app-id", "app-secret")
}

func (f *fakeChabi) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s := seen{Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery, Auth: r.Header.Get("Authorization"),
		UA: r.Header.Get("User-Agent"), XFF: r.Header.Get("X-Forwarded-For"),
		Cookie: r.Header.Get("Cookie"), Origin: r.Header.Get("Origin")}
	if b, _ := io.ReadAll(r.Body); len(b) > 0 {
		if err := json.Unmarshal(b, &s.Body); err != nil {
			f.t.Errorf("%s %s: body is not JSON: %v", r.Method, r.URL.Path, err)
		}
	}
	f.mu.Lock()
	f.got = append(f.got, s)
	f.mu.Unlock()
	answer, ok := f.answers[r.Method+" "+r.URL.Path]
	if !ok {
		f.t.Errorf("unexpected call %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusTeapot)
		return
	}
	answer(w)
}

func (f *fakeChabi) last() seen {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.got[len(f.got)-1]
}

func reply(status int, body string) func(w http.ResponseWriter) {
	return func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		io.WriteString(w, body)
	}
}

var basic = "Basic " + base64.StdEncoding.EncodeToString([]byte("app-id:app-secret"))

const tokensBody = `{"data":{"access_token":"at","token_type":"Bearer","expires_in":900,"refresh_token":"rt","refresh_expires_in":2592000,"session_id":"sid-1","user":{"id":"u"}},"meta":{}}`

func TestRESTAppCallsUseBasicAndForwardTheBrowser(t *testing.T) {
	f, c := newFake(t, map[string]func(http.ResponseWriter){
		"POST /api/v1/auth/login":      reply(200, tokensBody),
		"POST /api/v1/auth/login/mfa":  reply(200, tokensBody),
		"POST /api/v1/auth/refresh":    reply(200, tokensBody),
		"POST /api/v1/auth/logout":     reply(204, ""),
		"POST /api/v1/auth/introspect": reply(200, `{"data":{"active":true,"sub":"u1","email":"a@example.com","roles":["editor"],"permissions":["notes:read"],"sid":"sid-1","tid":"t1","client_id":"app-id"}}`),
	})
	meta := ClientMeta{UserAgent: "Browser/1.0", ForwardedFor: "203.0.113.7"}
	ctx := WithMeta(context.Background(), meta)

	check := func(op string, wantBody map[string]any) {
		t.Helper()
		s := f.last()
		if s.Auth != basic {
			t.Errorf("%s: Authorization %q, want application Basic", op, s.Auth)
		}
		if s.UA != meta.UserAgent || s.XFF != meta.ForwardedFor {
			t.Errorf("%s: User-Agent %q X-Forwarded-For %q, want the browser's", op, s.UA, s.XFF)
		}
		if s.Cookie != "" || s.Origin != "" {
			t.Errorf("%s: forwarded Cookie or Origin", op)
		}
		for k, v := range wantBody {
			if s.Body[k] != v {
				t.Errorf("%s: body %s = %v, want %v", op, k, s.Body[k], v)
			}
		}
		for k := range s.Body {
			if strings.Contains(k, "client") {
				t.Errorf("%s: client credentials in the body (%s)", op, k)
			}
		}
	}

	tok, err := c.Login(ctx, "a@example.com", "pw", meta)
	if err != nil {
		t.Fatal(err)
	}
	want := Tokens{AccessToken: "at", ExpiresIn: 900, RefreshToken: "rt", RefreshExpiresIn: 2592000, SessionID: "sid-1"}
	if tok != want {
		t.Errorf("Login tokens %+v, want %+v", tok, want)
	}
	check("Login", map[string]any{"email": "a@example.com", "password": "pw"})

	if _, err := c.LoginMFA(ctx, "mt", "123456", meta); err != nil {
		t.Fatal(err)
	}
	check("LoginMFA", map[string]any{"mfa_token": "mt", "mfa_code": "123456"})

	if _, err := c.Refresh(ctx, "rt", meta); err != nil {
		t.Fatal(err)
	}
	check("Refresh", map[string]any{"refresh_token": "rt"})

	if err := c.Logout(ctx, "rt", meta); err != nil {
		t.Fatal(err)
	}
	check("Logout", map[string]any{"refresh_token": "rt"})

	in, err := c.Introspect(ctx, "at")
	if err != nil {
		t.Fatal(err)
	}
	if !in.Active || in.Sub != "u1" || in.SessionID != "sid-1" || in.Roles[0] != "editor" || in.Permissions[0] != "notes:read" ||
		in.TenantID != "t1" || in.ClientID != "app-id" {
		t.Errorf("Introspect = %+v", in)
	}
	check("Introspect", map[string]any{"token": "at"})
}

func TestRESTManage(t *testing.T) {
	f, c := newFake(t, map[string]func(http.ResponseWriter){
		"GET /api/v1/tenants/t1/users": func(w http.ResponseWriter) {
			w.Header().Set("ETag", `"e1"`)
			reply(200, `{"data":[{"id":"u1"}],"meta":{"request_id":"r"}}`)(w)
		},
		"PATCH /api/v1/tenants/t1/roles/r1":           reply(200, `{"data":{"id":"r1"}}`),
		"DELETE /api/v1/tenants/t1/sessions/s 1":      reply(204, ""),
		"GET /api/v1/tenants/t1/roles":                reply(200, `not json`),
		"GET /api/v1/tenants/t1/roles/r9":             reply(404, `{"error":{"code":"not_found","message":"m"}}`),
		"PUT /api/v1/tenants/t1/roles/r1/permissions": reply(412, `{"error":{"code":"precondition_failed","message":"m"}}`),
	})
	meta := ClientMeta{UserAgent: "Browser/1.0", ForwardedFor: "203.0.113.7"}
	ctx := WithMeta(context.Background(), meta)

	res, err := c.Manage(ctx, "at", ManageRequest{Method: "GET", Path: "/api/v1/tenants/t1/users",
		Query: map[string][]string{"email": {"a b"}}})
	if err != nil || res.Status != 200 || res.ETag != `"e1"` || !strings.Contains(string(res.Body), `"meta"`) {
		t.Fatalf("Manage GET = %+v, %v", res, err)
	}
	s := f.last()
	if s.Auth != "Bearer at" || s.UA != meta.UserAgent || s.XFF != meta.ForwardedFor || s.Query != "email=a+b" {
		t.Errorf("Manage GET sent %+v", s)
	}

	res, err = c.Manage(ctx, "at", ManageRequest{Method: "PATCH", Path: "/api/v1/tenants/t1/roles/r1",
		Body: []byte(`{"name":"x"}`), IfMatch: `"e1"`})
	if err != nil || res.Status != 200 {
		t.Fatalf("Manage PATCH = %+v, %v", res, err)
	}
	if s := f.last(); s.Body["name"] != "x" || s.Auth != "Bearer at" {
		t.Errorf("Manage PATCH sent %+v", s)
	}

	res, err = c.Manage(ctx, "at", ManageRequest{Method: "DELETE", Path: "/api/v1/tenants/t1/sessions/s%201"})
	if err != nil || res.Status != 204 || res.Body != nil {
		t.Fatalf("Manage DELETE = %+v, %v", res, err)
	}

	if _, err := c.Manage(ctx, "at", ManageRequest{Method: "GET", Path: "/api/v1/tenants/t1/roles"}); asError(t, err).Code != "upstream_error" {
		t.Errorf("a body that is not JSON: %v", err)
	}
	if e := asError(t, func() error {
		_, err := c.Manage(ctx, "at", ManageRequest{Method: "GET", Path: "/api/v1/tenants/t1/roles/r9"})
		return err
	}()); e.Code != "not_found" || e.Status != 404 {
		t.Errorf("not_found answered %s %d", e.Code, e.Status)
	}
	if e := asError(t, func() error {
		_, err := c.Manage(ctx, "at", ManageRequest{Method: "PUT", Path: "/api/v1/tenants/t1/roles/r1/permissions", Body: []byte(`{}`)})
		return err
	}()); e.Code != "precondition_failed" || e.Status != 412 {
		t.Errorf("precondition_failed answered %s %d", e.Code, e.Status)
	}

	// Manage never leaves the management API, whatever path it is handed.
	f.mu.Lock()
	before := len(f.got)
	f.mu.Unlock()
	for _, p := range []string{"/api/v1/auth/login", "/api/v1/tenants", "/api/v1/tenants/t1/../../auth/login",
		"/api/v1/tenants/./x", "/api/v1/tenants/t1/users?x=1", "https://elsewhere/api/v1/tenants/t1"} {
		if _, err := c.Manage(ctx, "at", ManageRequest{Method: "GET", Path: p}); asError(t, err).Code != "upstream_error" {
			t.Errorf("Manage(%q) = %v, want upstream_error", p, err)
		}
	}
	f.mu.Lock()
	after := len(f.got)
	f.mu.Unlock()
	if after != before {
		t.Errorf("Manage sent %d requests outside /api/v1/tenants/", after-before)
	}
}

func asError(t *testing.T, err error) *Error {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("error %v is not a *chabi.Error", err)
	}
	return e
}

func TestRESTErrors(t *testing.T) {
	cases := []struct {
		name       string
		answer     func(http.ResponseWriter)
		code       string
		status     int
		details    map[string]string
		retryAfter string
	}{
		{"mfa_required keeps its details for the backend",
			reply(401, `{"error":{"code":"mfa_required","message":"m","details":{"mfa_token":"mt","expires_in":"300"}},"meta":{}}`),
			"mfa_required", 401, map[string]string{"mfa_token": "mt", "expires_in": "300"}, ""},
		{"known code, status from the contract table",
			reply(400, `{"error":{"code":"account_locked","message":"locked","details":{"retry_after_seconds":"60"}}}`),
			"account_locked", 423, map[string]string{"retry_after_seconds": "60"}, ""},
		{"validation details", reply(400, `{"error":{"code":"validation_failed","message":"bad","details":{"email":"invalid"}}}`),
			"validation_failed", 400, map[string]string{"email": "invalid"}, ""},
		{"internal_error is upstream_error", reply(500, `{"error":{"code":"internal_error","message":"x"}}`),
			"upstream_error", 502, nil, ""},
		{"unknown code is upstream_error", reply(418, `{"error":{"code":"new_thing","message":"x","details":{"secret":"s"}}}`),
			"upstream_error", 502, nil, ""},
		{"proxy 503 without Chabi's body", reply(503, `<html>down</html>`), "chabi_unavailable", 503, nil, ""},
		{"proxy 502 empty", reply(502, ``), "chabi_unavailable", 503, nil, ""},
		{"500 without Chabi's body", reply(500, `oops`), "upstream_error", 502, nil, ""},
		{"redirect not followed", func(w http.ResponseWriter) {
			w.Header().Set("Location", "/elsewhere")
			w.WriteHeader(302)
		}, "upstream_error", 502, nil, ""},
		{"success without data", reply(200, `{"nope":1}`), "upstream_error", 502, nil, ""},
		{"success not JSON", reply(200, `nope`), "upstream_error", 502, nil, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, c := newFake(t, map[string]func(http.ResponseWriter){"POST /api/v1/auth/login": tc.answer})
			_, err := c.Login(context.Background(), "a@example.com", "pw", ClientMeta{})
			e := asError(t, err)
			if e.Code != tc.code || e.Status != tc.status {
				t.Fatalf("got %s %d, want %s %d", e.Code, e.Status, tc.code, tc.status)
			}
			if len(e.Details) != len(tc.details) {
				t.Fatalf("details %v, want %v", e.Details, tc.details)
			}
			for k, v := range tc.details {
				if e.Details[k] != v {
					t.Errorf("details[%s] = %q, want %q", k, e.Details[k], v)
				}
			}
		})
	}
}

func TestRESTNoAnswerIsUnavailable(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close() // nothing listens there now
	c := NewREST("http://"+addr, "app-id", "app-secret")
	_, err = c.Manage(context.Background(), "at", ManageRequest{Method: "GET", Path: "/api/v1/tenants/t1/users"})
	if e := asError(t, err); e.Code != "chabi_unavailable" || e.Status != 503 {
		t.Fatalf("got %s %d", e.Code, e.Status)
	}
}

func TestRESTUserAgentCut(t *testing.T) {
	f, c := newFake(t, map[string]func(http.ResponseWriter){"GET /api/v1/tenants/t1/users": reply(200, `{"data":[]}`)})
	ctx := WithMeta(context.Background(), ClientMeta{UserAgent: strings.Repeat("x", 600)})
	if _, err := c.Manage(ctx, "at", ManageRequest{Method: "GET", Path: "/api/v1/tenants/t1/users"}); err != nil {
		t.Fatal(err)
	}
	if n := len(f.last().UA); n != 512 {
		t.Errorf("User-Agent is %d bytes, want 512", n)
	}
	if f.last().XFF != "" {
		t.Error("X-Forwarded-For sent without an address")
	}
}
