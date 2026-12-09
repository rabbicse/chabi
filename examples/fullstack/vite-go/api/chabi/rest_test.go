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
	"time"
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
		"POST /api/v1/auth/register":   reply(201, `{"data":{"id":"u1","email":"a@example.com","name":"A"}}`),
		"POST /api/v1/auth/introspect": reply(200, `{"data":{"active":true,"sub":"u1","email":"a@example.com","roles":["editor"],"permissions":["notes:read"],"sid":"sid-1"}}`),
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

	u, err := c.Register(ctx, Register{Email: "a@example.com", Password: "pw"})
	if err != nil || u.ID != "u1" {
		t.Fatalf("Register = %+v, %v", u, err)
	}
	check("Register", map[string]any{"email": "a@example.com", "password": "pw"})
	if _, ok := f.last().Body["name"]; ok {
		t.Error("Register sent an empty name")
	}
	if _, err := c.Register(ctx, Register{Email: "a@example.com", Password: "pw", Name: "Ada"}); err != nil {
		t.Fatal(err)
	}
	check("Register with name", map[string]any{"name": "Ada"})

	in, err := c.Introspect(ctx, "at")
	if err != nil {
		t.Fatal(err)
	}
	if !in.Active || in.Sub != "u1" || in.SessionID != "sid-1" || in.Roles[0] != "editor" || in.Permissions[0] != "notes:read" {
		t.Errorf("Introspect = %+v", in)
	}
	check("Introspect", map[string]any{"token": "at"})
}

func TestRESTUserCallsUseBearer(t *testing.T) {
	f, c := newFake(t, map[string]func(http.ResponseWriter){
		"GET /api/v1/users/me":                   reply(200, `{"data":{"id":"u1","email":"a@example.com","name":"Ada","roles":["reader"],"permissions":["notes:read"]}}`),
		"GET /api/v1/users/me/sessions":          reply(200, `{"data":[{"id":"s1","ip":"203.0.113.7","user_agent":"Browser/1.0","created_at":"2026-12-09T10:11:12.345+02:00"}]}`),
		"DELETE /api/v1/users/me/sessions/s 1":   reply(204, ""),
		"GET /api/v1/users/me/mfa":               reply(200, `{"data":{"enabled":true,"recovery_codes_left":7}}`),
		"POST /api/v1/users/me/mfa/totp":         reply(200, `{"data":{"secret":"SECRET","otpauth_uri":"otpauth://totp/x"}}`),
		"POST /api/v1/users/me/mfa/totp/confirm": reply(200, `{"data":{"recovery_codes":["AAAA-BBBB-CCCC-DDDD"]}}`),
	})
	meta := ClientMeta{UserAgent: "Browser/1.0", ForwardedFor: "203.0.113.7"}
	ctx := WithMeta(context.Background(), meta)
	check := func(op string) {
		t.Helper()
		s := f.last()
		if s.Auth != "Bearer at" {
			t.Errorf("%s: Authorization %q, want the user's bearer token", op, s.Auth)
		}
		if s.UA != meta.UserAgent || s.XFF != meta.ForwardedFor {
			t.Errorf("%s: browser not forwarded", op)
		}
	}

	p, err := c.Me(ctx, "at")
	if err != nil || p.Sub != "u1" || p.Name != "Ada" || p.Roles[0] != "reader" {
		t.Fatalf("Me = %+v, %v", p, err)
	}
	check("Me")
	ss, err := c.Sessions(ctx, "at")
	if err != nil || len(ss) != 1 || ss[0].UserAgent != "Browser/1.0" ||
		!ss[0].CreatedAt.Equal(time.Date(2026, 12, 9, 8, 11, 12, 345e6, time.UTC)) {
		t.Fatalf("Sessions = %+v, %v", ss, err)
	}
	if q := f.last().Query; q != "limit=100" {
		t.Errorf("Sessions query %q, want limit=100", q)
	}
	check("Sessions")
	if err := c.RevokeSession(ctx, "at", "s 1"); err != nil {
		t.Fatal(err)
	}
	check("RevokeSession")
	m, err := c.MFA(ctx, "at")
	if err != nil || !m.Enabled || m.RecoveryCodesLeft != 7 {
		t.Fatalf("MFA = %+v, %v", m, err)
	}
	check("MFA")
	ts, err := c.BeginTOTP(ctx, "at", "pw")
	if err != nil || ts.Secret != "SECRET" || ts.OTPAuthURI != "otpauth://totp/x" {
		t.Fatalf("BeginTOTP = %+v, %v", ts, err)
	}
	if f.last().Body["password"] != "pw" {
		t.Error("BeginTOTP did not send the password")
	}
	check("BeginTOTP")
	codes, err := c.ConfirmTOTP(ctx, "at", "123456")
	if err != nil || len(codes) != 1 {
		t.Fatalf("ConfirmTOTP = %v, %v", codes, err)
	}
	if f.last().Body["mfa_code"] != "123456" {
		t.Error("ConfirmTOTP did not send mfa_code")
	}
	check("ConfirmTOTP")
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
	_, err = c.Me(context.Background(), "at")
	if e := asError(t, err); e.Code != "chabi_unavailable" || e.Status != 503 {
		t.Fatalf("got %s %d", e.Code, e.Status)
	}
}

func TestRESTUserAgentCut(t *testing.T) {
	f, c := newFake(t, map[string]func(http.ResponseWriter){"GET /api/v1/users/me/mfa": reply(200, `{"data":{"enabled":false,"recovery_codes_left":0}}`)})
	ctx := WithMeta(context.Background(), ClientMeta{UserAgent: strings.Repeat("x", 600)})
	if _, err := c.MFA(ctx, "at"); err != nil {
		t.Fatal(err)
	}
	if n := len(f.last().UA); n != 512 {
		t.Errorf("User-Agent is %d bytes, want 512", n)
	}
	if f.last().XFF != "" {
		t.Error("X-Forwarded-For sent without an address")
	}
}
