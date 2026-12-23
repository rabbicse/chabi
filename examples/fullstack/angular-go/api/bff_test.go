package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"example.com/chabi-fullstack-angular-go/chabi"
)

func TestCSRFRefusesForeignRequestsBeforeAnythingElse(t *testing.T) {
	h := newHarness(t, nil)
	h.fake.login = func(e, p string) (chabi.Tokens, error) { return h.tokens(), nil }
	cookie := h.sessionCookie(h.freshSession())
	cases := map[string][]string{
		"no Origin":           {"Content-Type: application/json"},
		"null Origin":         {"Origin: null", "Content-Type: application/json"},
		"foreign Origin":      {"Origin: http://evil.example", "Content-Type: application/json"},
		"other scheme":        {"Origin: https://localhost:3005", "Content-Type: application/json"},
		"other port":          {"Origin: http://localhost:3999", "Content-Type: application/json"},
		"trailing slash":      {"Origin: http://localhost:3005/", "Content-Type: application/json"},
		"look-alike host":     {"Origin: http://localhost:3005.evil.example", "Content-Type: application/json"},
		"look-alike prefix":   {"Origin: http://localhost:30055", "Content-Type: application/json"},
		"upper case":          {"Origin: HTTP://LOCALHOST:3005", "Content-Type: application/json"},
		"no Content-Type":     {"Origin: " + testOrigin},
		"form Content-Type":   {"Origin: " + testOrigin, "Content-Type: application/x-www-form-urlencoded"},
		"text Content-Type":   {"Origin: " + testOrigin, "Content-Type: text/plain"},
		"json-ish media type": {"Origin: " + testOrigin, "Content-Type: application/jsonx"},
		"two Origin headers":  {"Origin: " + testOrigin, "Origin: http://evil.example", "Content-Type: application/json"},
	}
	targets := []struct{ method, path, body string }{
		{"POST", "/bff/signin", `{"email":"ada@example.com","password":"pw"}`},
		{"POST", "/bff/signout", ""},
		{"DELETE", "/bff/sessions/sid-other", ""},
		{"POST", "/bff/notes", `{"text":"hi"}`},
		{"PUT", "/bff/no-such-route", ""}, // before routing: 403, not 404
	}
	for name, headers := range cases {
		for _, tg := range targets {
			w := h.do(tg.method, tg.path, tg.body, append(headers, cookie)...)
			if w.Code != 403 || errorCode(t, w) != "forbidden_origin" {
				t.Errorf("%s %s %s: %d %s, want 403 forbidden_origin", name, tg.method, tg.path, w.Code, w.Body)
			}
			if len(w.Header().Values("Set-Cookie")) != 0 {
				t.Errorf("%s %s %s: cookies changed", name, tg.method, tg.path)
			}
		}
	}
	if n := h.fake.n("Login") + h.fake.n("Logout") + h.fake.n("RevokeSession"); n != 0 {
		t.Errorf("refused requests reached Chabi %d times", n)
	}
	// The same requests pass with the right Origin and media type (charset and
	// case do not matter).
	for _, ct := range []string{"application/json", "Application/JSON; charset=utf-8"} {
		w := h.do("POST", "/bff/signin", `{"email":"ada@example.com","password":"pw"}`, "Origin: "+testOrigin, "Content-Type: "+ct)
		if w.Code != 200 {
			t.Errorf("Content-Type %q: %d %s", ct, w.Code, w.Body)
		}
	}
	// GET needs no Origin.
	if w := h.do("GET", "/bff/info", ""); w.Code != 200 {
		t.Errorf("GET /bff/info: %d", w.Code)
	}
}

func TestInfo(t *testing.T) {
	h := newHarness(t, nil)
	w := h.do("GET", "/bff/info", "")
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"stack":"angular-go","backend":"go","transport":"rest"}` {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}

// /bff/info reports the transport of the client in use, not a setting that
// could disagree with it (CONTRACT.md sections 4.7 and 5.1).
func TestInfoReportsTheClientsTransport(t *testing.T) {
	for _, name := range []string{"graphql", "grpc"} {
		h := newHarness(t, nil)
		h.fake.name = name
		w := h.do("GET", "/bff/info", "")
		if w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"stack":"angular-go","backend":"go","transport":"`+name+`"}` {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
}

func TestNewClientFollowsCHABI_TRANSPORT(t *testing.T) {
	for _, name := range []string{"rest", "graphql", "grpc"} {
		cfg := testConfig("http://127.0.0.1:1")
		cfg.Transport, cfg.GRPCTarget = name, "127.0.0.1:1"
		c, err := newClient(cfg)
		if err != nil || c.Name() != name {
			t.Fatalf("%s: %v, %v", name, c, err)
		}
	}
	cfg := testConfig("http://127.0.0.1:1")
	cfg.Transport = "soap"
	if _, err := newClient(cfg); err == nil {
		t.Error("an unknown transport started")
	}
}

func TestSignInSetsTheSessionCookieAndNoTokenInTheBody(t *testing.T) {
	h := newHarness(t, nil)
	tok := h.tokens()
	tok.RefreshExpiresIn = 3600
	h.fake.login = func(e, p string) (chabi.Tokens, error) {
		if e != "ada@example.com" || p != "pw" {
			t.Errorf("Login(%q, %q)", e, p)
		}
		return tok, nil
	}
	w := h.post("POST", "/bff/signin", `{"email":"ada@example.com","password":"pw","extra":1}`,
		"User-Agent: Browser/2", "X-Forwarded-For: 198.51.100.1", "Cookie: "+h.app.cookies.mfaName+"=old")
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"status":"signed_in"}` {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	cs := setCookies(w)
	sc := cs[h.app.cookies.name]
	if sc == nil || sc.MaxAge != 3600 {
		t.Fatalf("session cookie %+v, want Max-Age 3600", sc)
	}
	var got sessionData
	if err := h.app.cookies.session.Open(h.app.cookies.name, sc.Value, &got); err != nil {
		t.Fatal(err)
	}
	want := sessionData{AccessToken: tok.AccessToken, RefreshToken: "rt-1", ExpiresAt: h.clock.Now().Unix() + 900, SessionID: "sid-ada"}
	if got != want {
		t.Errorf("sealed %+v, want %+v", got, want)
	}
	if mc := cs[h.app.cookies.mfaName]; mc == nil || mc.MaxAge >= 0 {
		t.Error("the MFA cookie the request carried was not cleared")
	}
	// TRUST_PROXY_HEADERS is off: the socket address, not the header, and the browser's agent.
	m := h.fake.metas[0]
	if m.ForwardedFor != "192.0.2.10" || m.UserAgent != "Browser/2" {
		t.Errorf("forwarded %+v", m)
	}
}

func TestTrustProxyHeadersTakesTheRightMostEntryOfTheLastLine(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.TrustProxyHeaders = true })
	h.fake.login = func(e, p string) (chabi.Tokens, error) { return h.tokens(), nil }
	for _, tc := range []struct {
		xff  []string
		want string
	}{
		{[]string{"X-Forwarded-For: 1.1.1.1, 2.2.2.2", "X-Forwarded-For: 3.3.3.3, 198.51.100.9"}, "198.51.100.9"},
		{[]string{"X-Forwarded-For: 2001:db8::1"}, "2001:db8::1"},
		{[]string{"X-Forwarded-For: 1.1.1.1, not-an-ip"}, "192.0.2.10"},
		{nil, "192.0.2.10"},
	} {
		h.fake.metas = nil
		h.post("POST", "/bff/signin", `{"email":"a@example.com","password":"pw"}`, tc.xff...)
		if got := h.fake.metas[0].ForwardedFor; got != tc.want {
			t.Errorf("%v: forwarded %q, want %q", tc.xff, got, tc.want)
		}
	}
}

func TestSignInMFARequiredSetsTheMFACookieOnly(t *testing.T) {
	h := newHarness(t, nil)
	h.fake.login = func(e, p string) (chabi.Tokens, error) {
		return chabi.Tokens{}, chabi.FromChabi("mfa_required", "two-step", map[string]string{"mfa_token": "secret-mfa-token", "expires_in": "120"})
	}
	w := h.post("POST", "/bff/signin", `{"email":"ada@example.com","password":"pw"}`)
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"status":"mfa_required"}` {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if strings.Contains(w.Body.String()+strings.Join(w.Header().Values("Set-Cookie"), ""), "secret-mfa-token") {
		t.Fatal("the MFA token is readable in the response")
	}
	cs := setCookies(w)
	if cs[h.app.cookies.name] != nil {
		t.Error("the session cookie was touched")
	}
	mc := cs[h.app.cookies.mfaName]
	if mc == nil || mc.MaxAge != 300 {
		t.Fatalf("MFA cookie %+v, want Max-Age 300", mc)
	}
	var md mfaData
	if err := h.app.cookies.mfa.Open(h.app.cookies.mfaName, mc.Value, &md); err != nil {
		t.Fatal(err)
	}
	if md.MFAToken != "secret-mfa-token" || md.ExpiresAt != h.clock.Now().Unix()+120 {
		t.Errorf("MFA payload %+v", md)
	}

	// The MFA step: a wrong code keeps the cookie, the right one signs in.
	cookie := "Cookie: " + h.app.cookies.mfaName + "=" + mc.Value
	h.fake.loginMFA = func(mt, code string) (chabi.Tokens, error) {
		if mt != "secret-mfa-token" {
			t.Errorf("LoginMFA token %q", mt)
		}
		if code != "ABCD-EFGH-IJKL-MNOP" {
			return chabi.Tokens{}, chabi.FromChabi("invalid_mfa_code", "wrong", nil)
		}
		return h.tokens(), nil
	}
	w = h.post("POST", "/bff/signin/mfa", `{"code":"000000"}`, cookie)
	if w.Code != 401 || errorCode(t, w) != "invalid_mfa_code" || len(w.Header().Values("Set-Cookie")) != 0 {
		t.Fatalf("wrong code: %d %s %v", w.Code, w.Body, w.Header().Values("Set-Cookie"))
	}
	w = h.post("POST", "/bff/signin/mfa", `{"code":"ABCD-EFGH-IJKL-MNOP"}`, cookie)
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"status":"signed_in"}` {
		t.Fatalf("right code: %d %s", w.Code, w.Body)
	}
	cs = setCookies(w)
	if cs[h.app.cookies.name] == nil || cs[h.app.cookies.mfaName] == nil || cs[h.app.cookies.mfaName].MaxAge >= 0 {
		t.Error("the MFA step did not set the session and clear the MFA cookie")
	}

	// invalid_mfa_token clears the MFA cookie; rate_limited does not.
	h.fake.loginMFA = func(mt, code string) (chabi.Tokens, error) {
		return chabi.Tokens{}, chabi.FromChabi("rate_limited", "slow down", map[string]string{"retry_after_seconds": "7"})
	}
	w = h.post("POST", "/bff/signin/mfa", `{"code":"1"}`, cookie)
	if w.Code != 429 || w.Header().Get("Retry-After") != "7" || len(w.Header().Values("Set-Cookie")) != 0 {
		t.Errorf("rate_limited: %d Retry-After %q cookies %v", w.Code, w.Header().Get("Retry-After"), w.Header().Values("Set-Cookie"))
	}
	if strings.Contains(w.Body.String(), "details") {
		t.Errorf("details leaked: %s", w.Body)
	}
	h.fake.loginMFA = func(mt, code string) (chabi.Tokens, error) {
		return chabi.Tokens{}, chabi.FromChabi("invalid_mfa_token", "gone", nil)
	}
	w = h.post("POST", "/bff/signin/mfa", `{"code":"1"}`, cookie)
	if c := setCookies(w)[h.app.cookies.mfaName]; w.Code != 401 || c == nil || c.MaxAge >= 0 {
		t.Errorf("invalid_mfa_token: %d, MFA cookie not cleared", w.Code)
	}
	// Without an MFA cookie.
	w = h.post("POST", "/bff/signin/mfa", `{"code":"1"}`)
	if w.Code != 401 || errorCode(t, w) != "invalid_mfa_token" {
		t.Errorf("no MFA cookie: %d %s", w.Code, w.Body)
	}
}

func TestMFARequiredDetailsNeverReachTheBrowser(t *testing.T) {
	// If mfa_required arrives where no handler expects it, it is not passed on
	// with its details.
	h := newHarness(t, nil)
	h.fake.me = func(string) (chabi.Profile, error) {
		return chabi.Profile{}, chabi.FromChabi("mfa_required", "x", map[string]string{"mfa_token": "secret-mfa-token"})
	}
	w := h.do("GET", "/bff/me", "", h.sessionCookie(h.freshSession()))
	if strings.Contains(w.Body.String(), "secret-mfa-token") || strings.Contains(w.Body.String(), "details") {
		t.Fatalf("details leaked: %s", w.Body)
	}
	if w.Code != 502 || errorCode(t, w) != "upstream_error" {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	// Validation details are passed on.
	h.fake.login = func(e, p string) (chabi.Tokens, error) {
		return chabi.Tokens{}, chabi.FromChabi("validation_failed", "bad", map[string]string{"email": "invalid"})
	}
	w = h.post("POST", "/bff/signin", `{"email":"x","password":"pw"}`)
	if w.Code != 400 || !strings.Contains(w.Body.String(), `"details":{"email":"invalid"}`) {
		t.Errorf("validation_failed: %d %s", w.Code, w.Body)
	}
}

func TestSignUp(t *testing.T) {
	h := newHarness(t, nil)
	h.fake.register = func(r chabi.Register) (chabi.User, error) {
		if r.Name != "Ada" || r.Email != "ada@example.com" || r.Password != "pw" {
			t.Errorf("Register %+v", r)
		}
		return chabi.User{ID: "u"}, nil
	}
	h.fake.login = func(e, p string) (chabi.Tokens, error) { return h.tokens(), nil }
	w := h.post("POST", "/bff/signup", `{"name":"Ada","email":"ada@example.com","password":"pw"}`)
	if w.Code != 201 || strings.TrimSpace(w.Body.String()) != `{"status":"signed_in"}` || setCookies(w)[h.app.cookies.name] == nil {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	for _, code := range []string{"invalid_credentials", "email_not_verified", "mfa_required", "account_locked"} {
		h.fake.login = func(e, p string) (chabi.Tokens, error) { return chabi.Tokens{}, chabi.FromChabi(code, "x", nil) }
		w = h.post("POST", "/bff/signup", `{"name":"Ada","email":"ada@example.com","password":"pw"}`)
		if w.Code != 202 || strings.TrimSpace(w.Body.String()) != `{"status":"check_email"}` || len(w.Header().Values("Set-Cookie")) != 0 {
			t.Errorf("%s: %d %s", code, w.Code, w.Body)
		}
	}
	h.fake.register = func(r chabi.Register) (chabi.User, error) {
		return chabi.User{}, chabi.FromChabi("email_taken", "x", nil)
	}
	w = h.post("POST", "/bff/signup", `{"email":"ada@example.com","password":"pw"}`)
	if w.Code != 409 || errorCode(t, w) != "email_taken" {
		t.Errorf("email_taken: %d %s", w.Code, w.Body)
	}
}

func TestBodies(t *testing.T) {
	h := newHarness(t, nil)
	h.fake.login = func(e, p string) (chabi.Tokens, error) { return h.tokens(), nil }
	for _, tc := range []struct {
		body, code string
		status     int
	}{
		{`[]`, "invalid_json", 400},
		{`null`, "invalid_json", 400},
		{`{"email":`, "invalid_json", 400},
		{`{"email":1,"password":"pw"}`, "validation_failed", 400},
		{`{"email":null,"password":"pw"}`, "validation_failed", 400},
		{`{"email":"` + strings.Repeat("a", 16<<10) + `"}`, "payload_too_large", 413},
	} {
		w := h.post("POST", "/bff/signin", tc.body)
		if w.Code != tc.status || errorCode(t, w) != tc.code {
			t.Errorf("%.30s: %d %s", tc.body, w.Code, w.Body)
		}
	}
	w := h.post("POST", "/bff/signin", `{"email":1}`)
	if !strings.Contains(w.Body.String(), `"details":{"email":`) {
		t.Errorf("validation_failed without the member: %s", w.Body)
	}
	// A missing member is "".
	h.fake.login = func(e, p string) (chabi.Tokens, error) {
		if e != "" || p != "" {
			t.Errorf("Login(%q, %q)", e, p)
		}
		return chabi.Tokens{}, chabi.FromChabi("invalid_credentials", "x", nil)
	}
	if w := h.post("POST", "/bff/signin", `{}`); w.Code != 401 {
		t.Errorf("empty object: %d", w.Code)
	}
}

func TestSessionEndpointsNeedAnOpeningCookie(t *testing.T) {
	h := newHarness(t, nil)
	for _, cookie := range []string{"", "Cookie: chabi-angular-go=garbage", "Cookie: chabi-angular-go=" + vectorMFA} {
		hs := []string{}
		if cookie != "" {
			hs = append(hs, cookie)
		}
		w := h.do("GET", "/bff/me", "", hs...)
		if w.Code != 401 || errorCode(t, w) != "missing_session" {
			t.Errorf("%q: %d %s", cookie, w.Code, w.Body)
		}
		if cookie != "" {
			if c := setCookies(w)[h.app.cookies.name]; c == nil || c.MaxAge >= 0 || c.Value != "" {
				t.Errorf("%q: the cookie that failed to open was not cleared", cookie)
			}
		}
	}
	if h.fake.n("Me") != 0 {
		t.Error("Chabi was called without a session")
	}
}

func TestSessionAccessTokenIsVerified(t *testing.T) {
	h := newHarness(t, nil)
	s := h.freshSession()
	s.AccessToken = tokenFor(t, h.clock.Now(), func(c *TestClaims) { c.Audience = []string{"someone-else"} })
	w := h.do("GET", "/bff/me", "", h.sessionCookie(s))
	if w.Code != 401 || errorCode(t, w) != "invalid_token" {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if c := setCookies(w)[h.app.cookies.name]; c == nil || c.MaxAge >= 0 {
		t.Error("cookie not cleared")
	}
}

func TestSessionEndpoints(t *testing.T) {
	h := newHarness(t, nil)
	cookie := h.sessionCookie(h.freshSession())
	h.fake.me = func(a string) (chabi.Profile, error) {
		return chabi.Profile{Sub: "user-ada", Email: "ada@example.com", Name: "Ada", Roles: []string{"writer"}}, nil
	}
	w := h.do("GET", "/bff/me", "", cookie, "User-Agent: Browser/3")
	want := `{"sub":"user-ada","email":"ada@example.com","name":"Ada","roles":["writer"],"permissions":[],"session_id":"sid-ada"}`
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != want {
		t.Fatalf("me: %d %s", w.Code, w.Body)
	}
	if m := h.fake.metas[len(h.fake.metas)-1]; m.UserAgent != "Browser/3" || m.ForwardedFor != "192.0.2.10" {
		t.Errorf("user call forwarded %+v", m)
	}

	h.fake.introspect = func(tok string) (chabi.Introspection, error) {
		return chabi.Introspection{Active: true, Sub: "user-ada", Email: "ada@example.com", SessionID: "sid-ada"}, nil
	}
	w = h.do("GET", "/bff/me/live", "", cookie)
	want = `{"active":true,"sub":"user-ada","email":"ada@example.com","roles":[],"permissions":[],"session_id":"sid-ada"}`
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != want {
		t.Fatalf("me/live: %d %s", w.Code, w.Body)
	}
	h.fake.introspect = func(tok string) (chabi.Introspection, error) { return chabi.Introspection{}, nil }
	w = h.do("GET", "/bff/me/live", "", cookie)
	if w.Code != 401 || errorCode(t, w) != "invalid_token" || setCookies(w)[h.app.cookies.name] == nil {
		t.Errorf("inactive: %d %s", w.Code, w.Body)
	}

	created := time.Date(2026, 12, 9, 10, 11, 12, 999e6, time.FixedZone("x", 3600))
	h.fake.sessions = func(a string) ([]chabi.Session, error) {
		return []chabi.Session{{ID: "sid-other", IP: "203.0.113.1", UserAgent: "Other", CreatedAt: created},
			{ID: "sid-ada", IP: "192.0.2.10", UserAgent: "Browser/3", CreatedAt: created}}, nil
	}
	w = h.do("GET", "/bff/sessions", "", cookie)
	want = `{"items":[{"id":"sid-other","ip":"203.0.113.1","user_agent":"Other","created_at":"2026-12-09T09:11:12Z","current":false},` +
		`{"id":"sid-ada","ip":"192.0.2.10","user_agent":"Browser/3","created_at":"2026-12-09T09:11:12Z","current":true}]}`
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != want {
		t.Fatalf("sessions: %d %s", w.Code, w.Body)
	}

	h.fake.mfa = func(a string) (chabi.MFAStatus, error) { return chabi.MFAStatus{}, nil }
	w = h.do("GET", "/bff/mfa", "", cookie)
	if strings.TrimSpace(w.Body.String()) != `{"enabled":false,"recovery_codes_left":0}` {
		t.Errorf("mfa: %s", w.Body)
	}
	h.fake.beginTOTP = func(a, p string) (chabi.TOTPSetup, error) {
		if p != "pw" {
			t.Errorf("password %q", p)
		}
		return chabi.TOTPSetup{Secret: "S", OTPAuthURI: "otpauth://x"}, nil
	}
	w = h.post("POST", "/bff/mfa/totp", `{"password":"pw"}`, cookie)
	if strings.TrimSpace(w.Body.String()) != `{"secret":"S","otpauth_uri":"otpauth://x"}` {
		t.Errorf("totp: %s", w.Body)
	}
	h.fake.confirmTOTP = func(a, c string) ([]string, error) { return []string{"A", "B"}, nil }
	w = h.post("POST", "/bff/mfa/totp/confirm", `{"code":"123456"}`, cookie)
	if strings.TrimSpace(w.Body.String()) != `{"recovery_codes":["A","B"]}` {
		t.Errorf("confirm: %s", w.Body)
	}

	// A user call answered invalid_token clears the cookie.
	h.fake.mfa = func(a string) (chabi.MFAStatus, error) {
		return chabi.MFAStatus{}, chabi.FromChabi("invalid_token", "x", nil)
	}
	w = h.do("GET", "/bff/mfa", "", cookie)
	if w.Code != 401 || setCookies(w)[h.app.cookies.name] == nil {
		t.Errorf("invalid_token from Chabi: %d, cookie not cleared", w.Code)
	}
}

func TestRevokeSession(t *testing.T) {
	h := newHarness(t, nil)
	cookie := h.sessionCookie(h.freshSession())
	for _, bad := range []string{"/bff/sessions/" + strings.Repeat("a", 65), "/bff/sessions/a_b", "/bff/sessions/a.b"} {
		w := h.post("DELETE", bad, "", cookie)
		if w.Code != 404 || errorCode(t, w) != "not_found" {
			t.Errorf("%s: %d %s", bad, w.Code, w.Body)
		}
	}
	if h.fake.n("RevokeSession") != 0 {
		t.Error("a malformed ID reached Chabi")
	}
	w := h.post("DELETE", "/bff/sessions/sid-other", "", cookie)
	if w.Code != 204 || len(w.Header().Values("Set-Cookie")) != 0 {
		t.Errorf("other session: %d %v", w.Code, w.Header().Values("Set-Cookie"))
	}
	w = h.post("DELETE", "/bff/sessions/sid-ada", "", cookie)
	if c := setCookies(w)[h.app.cookies.name]; w.Code != 204 || c == nil || c.MaxAge >= 0 {
		t.Errorf("own session: %d, cookie not cleared", w.Code)
	}
	h.fake.revoke = func(a, id string) error { return chabi.FromChabi("not_found", "x", nil) }
	if w := h.post("DELETE", "/bff/sessions/sid-gone", "", cookie); w.Code != 404 {
		t.Errorf("Chabi not_found: %d", w.Code)
	}
}

func TestSignOut(t *testing.T) {
	h := newHarness(t, nil)
	var loggedOut []string
	h.fake.logout = func(rt string) error {
		loggedOut = append(loggedOut, rt)
		return chabi.Unavailable() // ignored
	}
	w := h.post("POST", "/bff/signout", "", h.sessionCookie(h.freshSession()))
	cs := setCookies(w)
	if w.Code != 204 || cs[h.app.cookies.name] == nil || cs[h.app.cookies.mfaName] == nil {
		t.Fatalf("%d %v", w.Code, w.Header().Values("Set-Cookie"))
	}
	if len(loggedOut) != 1 || loggedOut[0] != "rt-1" {
		t.Errorf("logged out %v", loggedOut)
	}
	// Without a cookie: still 204, both cleared, no Chabi call.
	w = h.post("POST", "/bff/signout", "")
	if w.Code != 204 || len(setCookies(w)) != 2 || len(loggedOut) != 1 {
		t.Errorf("without a cookie: %d %v", w.Code, loggedOut)
	}
}

// The contract's single-flight test: six concurrent requests on an expiring
// session make one Refresh call, all six succeed and all get the new cookie.
func TestRefreshIsMergedAcrossConcurrentRequests(t *testing.T) {
	h := newHarness(t, nil)
	s := h.freshSession()
	s.ExpiresAt = h.clock.Now().Add(10 * time.Second).Unix() // inside the 30 s leeway
	cookie := h.sessionCookie(s)
	release := make(chan struct{})
	h.fake.refresh = func(rt string) (chabi.Tokens, error) {
		<-release // hold the first call until every request has arrived
		if rt != "rt-1" {
			t.Errorf("refresh token %q", rt)
		}
		return chabi.Tokens{AccessToken: tokenFor(t, h.clock.Now(), nil), ExpiresIn: 900, RefreshToken: "rt-2", SessionID: "sid-ada", RefreshExpiresIn: 1000}, nil
	}
	h.fake.me = func(a string) (chabi.Profile, error) { return chabi.Profile{Sub: "user-ada"}, nil }

	var wg sync.WaitGroup
	codes := make([]int, 6)
	refreshed := make([]string, 6)
	for i := range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := h.do("GET", "/bff/me", "", cookie)
			codes[i] = w.Code
			if c := setCookies(w)[h.app.cookies.name]; c != nil {
				var got sessionData
				if h.app.cookies.session.Open(h.app.cookies.name, c.Value, &got) == nil {
					refreshed[i] = got.RefreshToken + "/" + got.SessionID
				}
			}
		}()
	}
	// Let the requests pile up behind the one call, then release it.
	for deadline := time.Now().Add(5 * time.Second); h.app.refresh.waiting() < 6; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			close(release)
			wg.Wait()
			t.Fatalf("only %d requests reached the refresh", h.app.refresh.waiting())
		}
	}
	close(release)
	wg.Wait()
	if n := h.fake.n("Refresh"); n != 1 {
		t.Errorf("%d Refresh calls, want 1", n)
	}
	for i := range 6 {
		if codes[i] != 200 || refreshed[i] != "rt-2/sid-ada" {
			t.Errorf("request %d: %d, cookie %q", i, codes[i], refreshed[i])
		}
	}
}

func TestRefreshOutcomes(t *testing.T) {
	expiring := func(h *harness, accessValid bool) string {
		s := h.freshSession()
		if accessValid {
			s.ExpiresAt = h.clock.Now().Add(10 * time.Second).Unix()
		} else {
			s.AccessToken = tokenFor(t, h.clock.Now(), func(c *TestClaims) { c.ExpiresAt = h.clock.Now().Add(-time.Minute).Unix() })
			s.ExpiresAt = h.clock.Now().Add(-time.Minute).Unix()
		}
		return h.sessionCookie(s)
	}
	t.Run("refused clears the cookie", func(t *testing.T) {
		h := newHarness(t, nil)
		h.fake.refresh = func(string) (chabi.Tokens, error) {
			return chabi.Tokens{}, chabi.FromChabi("refresh_token_reused", "x", nil)
		}
		w := h.do("GET", "/bff/me", "", expiring(h, true))
		if w.Code != 401 || errorCode(t, w) != "refresh_token_reused" {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		if c := setCookies(w)[h.app.cookies.name]; c == nil || c.MaxAge >= 0 {
			t.Error("not cleared")
		}
	})
	t.Run("not now with a live token continues", func(t *testing.T) {
		h := newHarness(t, nil)
		h.fake.refresh = func(string) (chabi.Tokens, error) { return chabi.Tokens{}, chabi.Unavailable() }
		h.fake.me = func(a string) (chabi.Profile, error) { return chabi.Profile{Sub: "user-ada"}, nil }
		w := h.do("GET", "/bff/me", "", expiring(h, true))
		if w.Code != 200 || len(w.Header().Values("Set-Cookie")) != 0 {
			t.Fatalf("%d %v", w.Code, w.Header().Values("Set-Cookie"))
		}
	})
	t.Run("not now with an expired token fails", func(t *testing.T) {
		h := newHarness(t, nil)
		h.fake.refresh = func(string) (chabi.Tokens, error) { return chabi.Tokens{}, chabi.Unavailable() }
		w := h.do("GET", "/bff/me", "", expiring(h, false))
		if w.Code != 503 || errorCode(t, w) != "chabi_unavailable" || len(w.Header().Values("Set-Cookie")) != 0 {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
	})
}

func TestUnknownRoutesAndMethods(t *testing.T) {
	h := newHarness(t, nil)
	for _, p := range []string{"/bff/nope", "/api/nope", "/bff/notes/a/b"} {
		w := h.do("GET", p, "")
		if w.Code != 404 || errorCode(t, w) != "not_found" {
			t.Errorf("%s: %d %s", p, w.Code, w.Body)
		}
	}
	w := h.post("PUT", "/bff/notes", `{}`)
	if w.Code != 405 || errorCode(t, w) != "method_not_allowed" || w.Header().Get("Allow") != "GET, HEAD, POST" {
		t.Errorf("PUT /bff/notes: %d %q %s", w.Code, w.Header().Get("Allow"), w.Body)
	}
	w = h.do("POST", "/api/me", "")
	if w.Code != 405 || w.Header().Get("Allow") != "GET, HEAD" {
		t.Errorf("POST /api/me: %d %q", w.Code, w.Header().Get("Allow"))
	}
}

const csp = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

func TestHeadersOnEveryResponse(t *testing.T) {
	dist := t.TempDir()
	os.WriteFile(filepath.Join(dist, "index.html"), []byte("<!doctype html><title>x</title>"), 0o644)
	for _, tc := range []struct {
		origin, csp, hsts string
	}{
		{"http://localhost:3005", csp, ""},
		{"https://app.example.com", csp + "; upgrade-insecure-requests", "max-age=63072000; includeSubDomains"},
	} {
		h := newHarness(t, func(c *Config) { c.AppOrigin = tc.origin; c.WebDist = dist })
		for _, r := range []struct {
			path    string
			status  int
			noStore bool
		}{
			{"/bff/info", 200, true}, {"/bff/nope", 404, true}, {"/api/me", 401, true}, {"/api/nope", 404, true},
			{"/", 200, false}, {"/missing.js", 404, false},
		} {
			w := h.do("GET", r.path, "")
			if w.Code != r.status {
				t.Errorf("%s %s: %d, want %d", tc.origin, r.path, w.Code, r.status)
			}
			hd := w.Header()
			if hd.Get("Content-Security-Policy") != tc.csp || hd.Get("X-Content-Type-Options") != "nosniff" ||
				hd.Get("Referrer-Policy") != "no-referrer" || hd.Get("Strict-Transport-Security") != tc.hsts {
				t.Errorf("%s %s: headers %v", tc.origin, r.path, hd)
			}
			if r.noStore && hd.Get("Cache-Control") != "no-store" {
				t.Errorf("%s: Cache-Control %q", r.path, hd.Get("Cache-Control"))
			}
			for k := range hd {
				if strings.HasPrefix(k, "Access-Control-") {
					t.Errorf("%s: %s set", r.path, k)
				}
			}
		}
	}
}

func TestStaticFiles(t *testing.T) {
	root := t.TempDir()
	dist := filepath.Join(root, "dist")
	os.MkdirAll(filepath.Join(dist, "assets"), 0o755)
	os.WriteFile(filepath.Join(dist, "index.html"), []byte("INDEX"), 0o644)
	os.WriteFile(filepath.Join(dist, "assets", "app.js"), []byte("JS"), 0o644)
	os.WriteFile(filepath.Join(root, "secret.txt"), []byte("SECRET"), 0o644)
	os.Symlink(filepath.Join(root, "secret.txt"), filepath.Join(dist, "link.txt"))
	h := newHarness(t, func(c *Config) { c.WebDist = dist })
	for _, tc := range []struct {
		path   string
		status int
		body   string
	}{
		{"/", 200, "INDEX"}, {"/dashboard", 200, "INDEX"}, {"/signin/mfa", 200, "INDEX"},
		{"/assets/app.js", 200, "JS"}, {"/assets/missing.js", 404, ""}, {"/assets", 200, "INDEX"},
		{"/assets/", 200, "INDEX"}, {"/../secret.txt", 404, ""}, {"/link.txt", 404, ""},
		{"/%2e%2e/secret.txt", 404, ""},
	} {
		w := h.do("GET", tc.path, "")
		if w.Code != tc.status || (tc.body != "" && w.Body.String() != tc.body) || strings.Contains(w.Body.String(), "SECRET") {
			t.Errorf("%s: %d %q", tc.path, w.Code, w.Body)
		}
		if tc.body == "INDEX" && w.Header().Get("Cache-Control") != "no-cache" {
			t.Errorf("%s: index.html Cache-Control %q", tc.path, w.Header().Get("Cache-Control"))
		}
	}
}

// Logs never hold secrets: passwords, tokens, cookie values or headers.
func TestLogsHoldNoSecrets(t *testing.T) {
	var buf bytes.Buffer
	h := newHarness(t, nil)
	h.app.log = log.New(&buf, "", 0)
	h.h = h.app.handler()
	h.fake.login = func(e, p string) (chabi.Tokens, error) { return h.tokens(), nil }
	h.fake.logout = func(string) error { return chabi.Unavailable() }
	h.fake.me = func(string) (chabi.Profile, error) { return chabi.Profile{}, chabi.Upstream("x") }
	w := h.post("POST", "/bff/signin", `{"email":"ada@example.com","password":"hunter2-password"}`, "Authorization: Basic c2VjcmV0")
	cookie := setCookies(w)[h.app.cookies.name]
	h.do("GET", "/bff/me", "", "Cookie: "+h.app.cookies.name+"="+cookie.Value)
	h.do("GET", "/api/me", "", "Authorization: Bearer "+h.tokens().AccessToken)
	h.post("POST", "/bff/signout", "", "Cookie: "+h.app.cookies.name+"="+cookie.Value)
	out := buf.String()
	if out == "" {
		t.Fatal("nothing was logged; the test would prove nothing")
	}
	for _, secret := range []string{"hunter2-password", "rt-1", cookie.Value, "c2VjcmV0", h.tokens().AccessToken[:40], "app-secret", testSecret} {
		if strings.Contains(out, secret) {
			t.Errorf("the log holds a secret (%.12s…):\n%s", secret, out)
		}
	}
}

func TestJSONEncodingDoesNotEscapeForHTML(t *testing.T) {
	// Note text is stored and returned exactly; the frontend escapes it.
	h := newHarness(t, nil)
	tok := h.tokens().AccessToken
	w := h.do("POST", "/api/notes", `{"text":"<b>&</b>"}`, "Authorization: Bearer "+tok)
	var n map[string]any
	json.Unmarshal(w.Body.Bytes(), &n)
	if n["text"] != "<b>&</b>" {
		t.Errorf("text %v", n["text"])
	}
	_ = http.StatusOK
}

// Sign-out while a refresh of the same cookie is in flight waits for it and
// ends the session with the new refresh token, not the spent one.
func TestSignOutDuringARefreshUsesTheNewestToken(t *testing.T) {
	h := newHarness(t, nil)
	s := h.freshSession()
	s.ExpiresAt = h.clock.Now().Add(10 * time.Second).Unix()
	cookie := h.sessionCookie(s)
	release := make(chan struct{})
	h.fake.refresh = func(rt string) (chabi.Tokens, error) {
		<-release
		return chabi.Tokens{AccessToken: tokenFor(t, h.clock.Now(), nil), ExpiresIn: 900, RefreshToken: "rt-2", SessionID: "sid-ada"}, nil
	}
	h.fake.me = func(string) (chabi.Profile, error) { return chabi.Profile{Sub: "user-ada"}, nil }
	var loggedOut []string
	var mu sync.Mutex
	h.fake.logout = func(rt string) error {
		mu.Lock()
		loggedOut = append(loggedOut, rt)
		mu.Unlock()
		return nil
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); h.do("GET", "/bff/me", "", cookie) }()
	for deadline := time.Now().Add(2 * time.Second); h.app.refresh.waiting() < 1; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			close(release)
			t.Fatal("the refresh did not start")
		}
	}
	go func() { defer wg.Done(); h.post("POST", "/bff/signout", "", cookie) }()
	time.Sleep(50 * time.Millisecond) // sign-out is now waiting on the refresh
	close(release)
	wg.Wait()
	if len(loggedOut) != 1 || loggedOut[0] != "rt-2" {
		t.Errorf("logged out with %v, want [rt-2]", loggedOut)
	}
}

// The logout call is not cut short when the browser goes away.
func TestSignOutLogoutSurvivesADisconnect(t *testing.T) {
	h := newHarness(t, nil)
	req := httptest.NewRequest("POST", "/bff/signout", nil)
	req.Header.Set("Origin", testOrigin)
	req.Header.Set("Content-Type", "application/json")
	k, v, _ := strings.Cut(h.sessionCookie(h.freshSession()), ": ")
	req.Header.Set(k, v)
	ctx, cancel := context.WithCancel(req.Context())
	cancel() // the browser has gone
	w := httptest.NewRecorder()
	h.h.ServeHTTP(w, req.WithContext(ctx))
	if w.Code != 204 || h.fake.n("Logout") != 1 {
		t.Fatalf("%d, %d Logout calls", w.Code, h.fake.n("Logout"))
	}
	lc := h.fake.logoutCtx
	if h.fake.logoutErr != nil {
		t.Error("Logout ran with the cancelled request context")
	}
	if d, ok := lc.Deadline(); !ok || time.Until(d) > chabi.Timeout {
		t.Errorf("Logout has no upstream deadline (%v, %v)", d, ok)
	}
}

// Every response carries at most one Set-Cookie per cookie name, so the
// browser never has to resolve two (the clear is the one kept).
func TestOneSetCookiePerName(t *testing.T) {
	h := newHarness(t, nil)
	check := func(what string, w *httptest.ResponseRecorder, wantCleared ...string) {
		t.Helper()
		for _, name := range []string{h.app.cookies.name, h.app.cookies.mfaName} {
			if n := len(setCookieLines(w, name)); n > 1 {
				t.Errorf("%s: %d Set-Cookie lines for %s: %v", what, n, name, w.Header().Values("Set-Cookie"))
			}
		}
		for _, name := range wantCleared {
			if c := setCookies(w)[name]; c == nil || c.MaxAge >= 0 {
				t.Errorf("%s: %s not cleared", what, name)
			}
		}
	}
	garbage := "Cookie: " + h.app.cookies.name + "=garbage; " + h.app.cookies.mfaName + "=garbage"
	check("sign-out with cookies that do not open", h.post("POST", "/bff/signout", "", garbage),
		h.app.cookies.name, h.app.cookies.mfaName)
	check("MFA step with a cookie that does not open", h.post("POST", "/bff/signin/mfa", `{"code":"1"}`, garbage),
		h.app.cookies.mfaName)

	// A refresh that succeeds with a token that then fails verification: the
	// new cookie is replaced by the clear.
	s := h.freshSession()
	s.ExpiresAt = h.clock.Now().Add(10 * time.Second).Unix()
	h.fake.refresh = func(string) (chabi.Tokens, error) {
		return chabi.Tokens{AccessToken: tokenFor(t, h.clock.Now(), func(c *TestClaims) { c.Audience = []string{"other"} }),
			ExpiresIn: 900, RefreshToken: "rt-2", SessionID: "sid-ada"}, nil
	}
	w := h.do("GET", "/bff/me", "", h.sessionCookie(s))
	if w.Code != 401 {
		t.Fatalf("refreshed to a bad token: %d %s", w.Code, w.Body)
	}
	check("refresh then a token that fails", w, h.app.cookies.name)
}
