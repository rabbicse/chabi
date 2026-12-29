package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testClientID     = "app_signin"
	testClientSecret = "sec-SECRET-signin"
	testPassword     = "pw-SECRET-1"
	redirectA        = "https://a.example/callback"
	redirectB        = "https://b.example/callback"
)

// fakeChabi records every call and answers from a script, in order.
type fakeChabi struct {
	t   *testing.T
	srv *httptest.Server

	mu      sync.Mutex
	calls   []fakeCall
	answers []fakeAnswer
}

type fakeCall struct {
	Path     string
	Body     map[string]any
	User     string
	Pass     string
	HasBasic bool
	Origin   string
}

type fakeAnswer struct {
	status int
	body   string
}

func newFake(t *testing.T) *fakeChabi {
	f := &fakeChabi{t: t}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		c := fakeCall{Path: r.URL.Path, Origin: r.Header.Get("Origin")}
		c.User, c.Pass, c.HasBasic = r.BasicAuth()
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(&c.Body); err != nil {
			t.Errorf("fake: body is not JSON: %q", raw)
		}
		f.mu.Lock()
		f.calls = append(f.calls, c)
		if len(f.answers) == 0 {
			f.mu.Unlock()
			t.Errorf("fake: unexpected call to %s", r.URL.Path)
			w.WriteHeader(500)
			return
		}
		a := f.answers[0]
		f.answers = f.answers[1:]
		f.mu.Unlock()
		if a.body != "" {
			w.Header().Set("Content-Type", "application/json")
		}
		w.WriteHeader(a.status)
		io.WriteString(w, a.body)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeChabi) script(a ...fakeAnswer) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.answers = append(f.answers, a...)
}

func (f *fakeChabi) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakeChabi) last() fakeCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) == 0 {
		f.t.Fatal("fake: no call")
	}
	return f.calls[len(f.calls)-1]
}

func okAnswer(redirectURI, ssoToken string) fakeAnswer {
	d := map[string]any{"code": "chc_code1", "state": "st", "redirect_uri": redirectURI,
		"redirect_to": redirectURI + "?code=chc_code1&state=st&iss=https%3A%2F%2Fchabi.example",
		"expires_in":  60, "iss": "https://chabi.example", "auth_time": "2026-12-08T10:00:00Z"}
	if ssoToken != "" {
		d["sso_token"] = ssoToken
		d["sso_expires_at"] = "2026-12-09T10:00:00Z"
	}
	b, _ := json.Marshal(map[string]any{"data": d, "meta": map[string]any{"request_id": "r1"}})
	return fakeAnswer{200, string(b)}
}

func errAnswer(status int, code string) fakeAnswer {
	return fakeAnswer{status, fmt.Sprintf(`{"error":{"code":%q,"message":"m"},"meta":{"request_id":"r1"}}`, code)}
}

// promptAnswer is a refusal that carries redirect_to, as Chabi gives for
// login_required, account_selection_required and consent_required.
func promptAnswer(code, redirectTo string) fakeAnswer {
	b, _ := json.Marshal(map[string]any{"error": map[string]any{"code": code, "message": "m",
		"details": map[string]string{"redirect_to": redirectTo}}, "meta": map[string]any{"request_id": "r1"}})
	return fakeAnswer{400, string(b)}
}

func mfaAnswer(token string) fakeAnswer {
	return fakeAnswer{401, fmt.Sprintf(`{"error":{"code":"mfa_required","message":"m","details":{"mfa_token":%q,"expires_in":"300"}},"meta":{}}`, token)}
}

// testApp is the sign-in app under test with everything it answered.
type testApp struct {
	t    *testing.T
	fake *fakeChabi
	srv  *server
	h    http.Handler
	logs *bytes.Buffer

	mu        sync.Mutex
	responses []*http.Response
	bodies    []string
}

func newTestApp(t *testing.T) *testApp {
	f := newFake(t)
	logs := &bytes.Buffer{}
	cfg := config{
		ChabiURL:     f.srv.URL,
		ClientID:     testClientID,
		ClientSecret: testClientSecret,
		TokenKey:     base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)),
		Cookie:       DefaultCookieName,
	}
	s, err := newServer(cfg, log.New(logs, "", 0), f.srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	return &testApp{t: t, fake: f, srv: s, h: s.handler(), logs: logs}
}

// browser keeps cookies the way a browser would for one origin.
type browser struct {
	app     *testApp
	cookies map[string]string
}

func (a *testApp) browser() *browser { return &browser{app: a, cookies: map[string]string{}} }

func (b *browser) do(r *http.Request) *http.Response {
	for n, v := range b.cookies {
		r.AddCookie(&http.Cookie{Name: n, Value: v})
	}
	rec := httptest.NewRecorder()
	b.app.h.ServeHTTP(rec, r)
	res := rec.Result()
	for _, c := range res.Cookies() {
		if c.MaxAge < 0 || c.Value == "" {
			delete(b.cookies, c.Name)
		} else {
			b.cookies[c.Name] = c.Value
		}
	}
	body, _ := io.ReadAll(res.Body)
	res.Body = io.NopCloser(bytes.NewReader(body))
	b.app.mu.Lock()
	b.app.responses = append(b.app.responses, res)
	b.app.bodies = append(b.app.bodies, string(body))
	b.app.mu.Unlock()
	return res
}

func (b *browser) get(path string) *http.Response {
	return b.do(httptest.NewRequest("GET", "https://signin.example"+path, nil))
}

func (b *browser) post(path string, form url.Values) *http.Response {
	r := httptest.NewRequest("POST", "https://signin.example"+path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return b.do(r)
}

func (b *browser) clone() *browser {
	c := &browser{app: b.app, cookies: map[string]string{}}
	for k, v := range b.cookies {
		c.cookies[k] = v
	}
	return c
}

func bodyOf(t *testing.T, res *http.Response) string {
	t.Helper()
	b, _ := io.ReadAll(res.Body)
	res.Body = io.NopCloser(bytes.NewReader(b))
	return string(b)
}

var hiddenRE = regexp.MustCompile(`name="(request|csrf)" value="([^"]*)"`)

// form is the hidden fields of a page's form.
type form struct{ request, csrf string }

func formOf(t *testing.T, res *http.Response) form {
	t.Helper()
	var f form
	for _, m := range hiddenRE.FindAllStringSubmatch(bodyOf(t, res), -1) {
		if m[1] == "request" {
			f.request = m[2]
		} else {
			f.csrf = m[2]
		}
	}
	if f.csrf == "" {
		t.Fatalf("no form on page (%d): %s", res.StatusCode, bodyOf(t, res))
	}
	return f
}

func authQuery(redirectURI string, extra ...string) string {
	q := url.Values{"client_id": {"app_x"}, "redirect_uri": {redirectURI}, "response_type": {"code"},
		"state": {"st"}, "code_challenge": {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGcSMw-cM"}, "code_challenge_method": {"S256"}}
	for i := 0; i+1 < len(extra); i += 2 {
		q.Set(extra[i], extra[i+1])
	}
	return "/authorize?" + q.Encode()
}

func wantRedirect(t *testing.T, res *http.Response, to string) {
	t.Helper()
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != to {
		t.Fatalf("want 303 to %q, got %d %q: %s", to, res.StatusCode, res.Header.Get("Location"), bodyOf(t, res))
	}
}

func wantNoRedirect(t *testing.T, res *http.Response) {
	t.Helper()
	if res.Header.Get("Location") != "" || (res.StatusCode >= 300 && res.StatusCode < 400) {
		t.Fatalf("redirected: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
}

// signIn signs a fresh browser in through the form, with Chabi giving token.
func (a *testApp) signIn(email, token string) *browser {
	a.t.Helper()
	b := a.browser()
	res := b.get(authQuery(redirectA))
	f := formOf(a.t, res)
	a.fake.script(okAnswer(redirectA, token))
	res = b.post("/login", url.Values{"request": {f.request}, "csrf": {f.csrf}, "email": {email}, "password": {testPassword}})
	wantRedirect(a.t, res, okRedirectTo(redirectA))
	return b
}

func okRedirectTo(redirectURI string) string {
	return redirectURI + "?code=chc_code1&state=st&iss=https%3A%2F%2Fchabi.example"
}

func TestAuthorizeSilentRedirectsToRedirectTo(t *testing.T) {
	a := newTestApp(t)
	b := a.signIn("ada@example.com", "chso_token1")
	a.fake.script(okAnswer(redirectB, ""))
	res := b.get(authQuery(redirectB))
	wantRedirect(t, res, okRedirectTo(redirectB))
	c := a.fake.last()
	if c.Path != "/api/v1/sso/authorize" || c.Body["sso_token"] != "chso_token1" {
		t.Fatalf("call %+v", c)
	}
	for _, k := range []string{"email", "password", "mfa_token", "mfa_code"} {
		if _, ok := c.Body[k]; ok {
			t.Fatalf("silent call sent %s", k)
		}
	}
}

func TestAuthorizeForwardsParamsUnchanged(t *testing.T) {
	a := newTestApp(t)
	b := a.signIn("ada@example.com", "chso_token1")
	want := map[string]string{
		"prompt": "select_account", "nonce": "n+/ ü&=?x", "scope": "openid email profile",
		"state": "s t&u=1+ü%", "client_id": "app_x", "redirect_uri": redirectB,
		"code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGcSMw-cM", "code_challenge_method": "S256", "response_type": "code",
	}
	a.fake.script(okAnswer(redirectB, ""))
	res := b.get(authQuery(redirectB, "prompt", want["prompt"], "max_age", "300", "nonce", want["nonce"],
		"scope", want["scope"], "state", want["state"]))
	wantRedirect(t, res, okRedirectTo(redirectB))
	c := a.fake.last()
	for k, v := range want {
		if c.Body[k] != v {
			t.Errorf("%s: got %q, want %q", k, c.Body[k], v)
		}
	}
	if c.Body["max_age"] != json.Number("300") {
		t.Errorf("max_age: got %v", c.Body["max_age"])
	}
}

func TestAuthorizeRejectsBadRequests(t *testing.T) {
	a := newTestApp(t)
	b := a.browser()
	ok := url.Values{"client_id": {"app_x"}, "redirect_uri": {redirectA}, "state": {"st"},
		"code_challenge": {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGcSMw-cM"}, "code_challenge_method": {"S256"}}
	cases := map[string]func(q url.Values){
		"no client_id":              func(q url.Values) { q.Del("client_id") },
		"no redirect_uri":           func(q url.Values) { q.Del("redirect_uri") },
		"no state":                  func(q url.Values) { q.Del("state") },
		"no code_challenge":         func(q url.Values) { q.Del("code_challenge") },
		"plain method":              func(q url.Values) { q.Set("code_challenge_method", "plain") },
		"repeated param":            func(q url.Values) { q.Add("redirect_uri", redirectB) },
		"sso_token in URL":          func(q url.Values) { q.Set("sso_token", "chso_attacker") },
		"email in URL":              func(q url.Values) { q.Set("email", "x@example.com") },
		"bad max_age":               func(q url.Values) { q.Set("max_age", "-1") },
		"max_age with leading zero": func(q url.Values) { q.Set("max_age", "007") },
		"max_age too long":          func(q url.Values) { q.Set("max_age", "1234567890123456789") },
	}
	for name, change := range cases {
		q := url.Values{}
		for k, v := range ok {
			q[k] = append([]string(nil), v...)
		}
		change(q)
		res := b.get("/authorize?" + q.Encode())
		if res.StatusCode != 400 || strings.Contains(bodyOf(t, res), `type="password"`) {
			t.Errorf("%s: got %d", name, res.StatusCode)
		}
		wantNoRedirect(t, res)
	}
	if a.fake.count() != 0 {
		t.Fatal("Chabi was called")
	}
}

func TestPromptNoneNeverShowsForm(t *testing.T) {
	a := newTestApp(t)

	// With an account: Chabi refuses.
	b := a.signIn("ada@example.com", "chso_token1")
	a.fake.script(errAnswer(400, "login_required"))
	res := b.get(authQuery(redirectB, "prompt", "none"))
	body := bodyOf(t, res)
	wantNoRedirect(t, res)
	if res.StatusCode != 400 || !strings.Contains(body, "login_required") || strings.Contains(body, `type="password"`) {
		t.Fatalf("got %d: %s", res.StatusCode, body)
	}

	// Without an account: Chabi is asked all the same, with no credentials and
	// no token, because only its answer says where the app may be answered.
	n := a.fake.count()
	a.fake.script(errAnswer(400, "login_required"))
	res = a.browser().get(authQuery(redirectB, "prompt", "none"))
	body = bodyOf(t, res)
	wantNoRedirect(t, res)
	if res.StatusCode != 400 || !strings.Contains(body, "login_required") || strings.Contains(body, `type="password"`) {
		t.Fatalf("got %d: %s", res.StatusCode, body)
	}
	if a.fake.count() != n+1 {
		t.Fatalf("%d calls without an account, want 1", a.fake.count()-n)
	}
	wantNoSignInSent(t, a.fake.last())
}

func wantNoSignInSent(t *testing.T, c fakeCall) {
	t.Helper()
	for _, k := range []string{"email", "password", "mfa_token", "mfa_code", "sso_token"} {
		if _, ok := c.Body[k]; ok {
			t.Errorf("the call sent %s", k)
		}
	}
}

func errorRedirectTo(redirectURI string) string {
	return redirectURI + "?error=login_required&iss=https%3A%2F%2Fchabi.example&state=st"
}

// TestPromptNoneFailureGoesBackToTheApp: the app asked for no page, so it gets
// Chabi's answer at its own redirect URI, with or without a shared sign-in.
func TestPromptNoneFailureGoesBackToTheApp(t *testing.T) {
	a := newTestApp(t)
	signedIn, fresh := a.signIn("ada@example.com", "chso_token1"), a.browser()
	for name, b := range map[string]*browser{"signed in": signedIn, "not signed in": fresh} {
		a.fake.script(promptAnswer("login_required", errorRedirectTo(redirectB)))
		res := b.get(authQuery(redirectB, "prompt", "none"))
		wantRedirect(t, res, errorRedirectTo(redirectB))
		if body := bodyOf(t, res); body != "" {
			t.Errorf("%s: the redirect has a page: %s", name, body)
		}
		if c := a.fake.last(); c.Body["prompt"] != "none" || c.Body["redirect_uri"] != redirectB {
			t.Errorf("%s: prompt or redirect_uri not forwarded", name)
		} else if name == "not signed in" {
			wantNoSignInSent(t, c)
		}
	}
	if logs := a.logs.String(); !strings.Contains(logs, "route=/authorize status=303 chabi_code=login_required") {
		t.Errorf("log lacks the refusal:\n%s", logs)
	}
	// The shared sign-in is kept: the next request still uses it.
	a.fake.script(okAnswer(redirectA, ""))
	wantRedirect(t, signedIn.get(authQuery(redirectA)), okRedirectTo(redirectA))
	if a.fake.last().Body["sso_token"] != "chso_token1" {
		t.Error("the sso_token was dropped")
	}

	// Without prompt=none the form is shown, whatever Chabi's error carries.
	for prompt, code := range map[string]string{"login": "login_required", "select_account": "account_selection_required"} {
		a.fake.script(promptAnswer(code, redirectB+"?error="+code))
		res := signedIn.get(authQuery(redirectB, "prompt", prompt))
		wantNoRedirect(t, res)
		if res.StatusCode != 200 || formOf(t, res).request == "" {
			t.Errorf("prompt=%s: got %d, want the form", prompt, res.StatusCode)
		}
	}
}

// TestErrorRedirectOnlyToChabisAnswer: an error answer leads back to the app
// only under the rule for a success; anything else is a page.
func TestErrorRedirectOnlyToChabisAnswer(t *testing.T) {
	const query = "?error=login_required&state=st"
	bad := map[string]string{
		"no redirect_to":       "",
		"other host":           "https://evil.example/callback" + query,
		"other app":            redirectB + query,
		"host as a prefix":     "https://a.example.evil.example/callback" + query,
		"other scheme":         "http://a.example/callback" + query,
		"other path":           "https://a.example/other" + query,
		"longer path":          redirectA + "x" + query,
		"path with dots":       redirectA + "/../other" + query,
		"user info":            "https://a.example@evil.example/callback" + query,
		"user info, same host": "https://evil.example@a.example/callback" + query,
		"no query":             redirectA,
		"fragment, no query":   redirectA + "#error=login_required",
		"fragment":             redirectA + query + "#x",
		"line breaks":          redirectA + query + "\r\nSet-Cookie: x=y",
		"line feed":            redirectA + query + "\n",
		"leading space":        " " + redirectA + query,
		"space":                redirectA + query + " x",
		"tab":                  redirectA + query + "\tx",
		"carriage return":      redirectA + query + "\rx",
	}
	for name, to := range bad {
		t.Run(name, func(t *testing.T) {
			a := newTestApp(t)
			for who, b := range map[string]*browser{"signed in": a.signIn("ada@example.com", "chso_token1"), "not signed in": a.browser()} {
				if to == "" {
					a.fake.script(errAnswer(400, "login_required"))
				} else {
					a.fake.script(promptAnswer("login_required", to))
				}
				res := b.get(authQuery(redirectA, "prompt", "none"))
				wantNoRedirect(t, res)
				body := bodyOf(t, res)
				if res.StatusCode != 400 || !strings.Contains(body, "login_required") || strings.Contains(body, "type=\"password\"") {
					t.Errorf("%s: got %d, want the error page", who, res.StatusCode)
				}
				if strings.Contains(body, "evil.example") {
					t.Errorf("%s: the page shows the refused address", who)
				}
				// The log says that an address was refused, but not which.
				want := "route=/authorize status=400 chabi_code=login_required\n"
				if to != "" {
					want = "route=/authorize status=400 chabi_code=login_required redirect_to=refused\n"
				}
				if logs := a.logs.String(); !strings.HasSuffix(logs, want) || to != "" && strings.Contains(logs, to) {
					t.Errorf("%s: the log does not end with %q, or shows the address:\n%s", who, want, logs)
				}
			}
		})
	}
}

func TestLoginSendsOldTokenAndRotatesSession(t *testing.T) {
	a := newTestApp(t)
	b := a.signIn("ada@example.com", "chso_token1")
	old := b.clone()
	if !strings.Contains(bodyOf(t, old.get("/")), "Signed in as ada@example.com") {
		t.Fatal("not signed in")
	}

	a.fake.script(errAnswer(400, "login_required"))
	res := b.get(authQuery(redirectB, "prompt", "login"))
	if !strings.Contains(bodyOf(t, res), "Signed in as ada@example.com") {
		t.Fatal("form does not say who is signed in")
	}
	f := formOf(t, res)
	a.fake.script(okAnswer(redirectB, "chso_token2"))
	res = b.post("/login", url.Values{"request": {f.request}, "csrf": {f.csrf}, "email": {"bob@example.com"}, "password": {testPassword}})
	wantRedirect(t, res, okRedirectTo(redirectB))

	c := a.fake.last()
	if c.Body["sso_token"] != "chso_token1" || c.Body["email"] != "bob@example.com" || c.Body["password"] != testPassword {
		t.Fatalf("call %+v", c.Body)
	}
	if b.cookies[DefaultCookieName] == old.cookies[DefaultCookieName] {
		t.Fatal("session ID did not change")
	}
	if strings.Contains(bodyOf(t, old.get("/")), "Signed in as") {
		t.Fatal("old cookie still finds the account")
	}
	if !strings.Contains(bodyOf(t, b.get("/")), "Signed in as bob@example.com") {
		t.Fatal("new cookie does not find the new account")
	}
}

func TestMFAStep(t *testing.T) {
	a := newTestApp(t)
	b := a.browser()
	f := formOf(t, b.get(authQuery(redirectA)))
	a.fake.script(mfaAnswer("mfa_tok_1"))
	res := b.post("/login", url.Values{"request": {f.request}, "csrf": {f.csrf}, "email": {"ada@example.com"}, "password": {testPassword}})
	body := bodyOf(t, res)
	if !strings.Contains(body, `name="code"`) || !strings.Contains(body, ">Code<") || strings.Contains(body, "mfa_tok_1") {
		t.Fatalf("not the MFA form: %s", body)
	}
	f2 := formOf(t, res)
	if f2.request == f.request {
		t.Fatal("request ID reused")
	}

	// A wrong code shows the form again.
	a.fake.script(errAnswer(401, "invalid_mfa_code"))
	res = b.post("/mfa", url.Values{"request": {f2.request}, "csrf": {f2.csrf}, "code": {"000000"}})
	if !strings.Contains(bodyOf(t, res), `name="code"`) {
		t.Fatal("no MFA form after a wrong code")
	}
	f3 := formOf(t, res)

	a.fake.script(okAnswer(redirectA, "chso_token1"))
	res = b.post("/mfa", url.Values{"request": {f3.request}, "csrf": {f3.csrf}, "code": {"123456"}})
	wantRedirect(t, res, okRedirectTo(redirectA))
	c := a.fake.last()
	if c.Body["mfa_token"] != "mfa_tok_1" || c.Body["mfa_code"] != "123456" {
		t.Fatalf("call %+v", c.Body)
	}
	if _, ok := c.Body["password"]; ok {
		t.Fatal("password sent at the MFA step")
	}
	if !strings.Contains(bodyOf(t, b.get("/")), "Signed in as ada@example.com") {
		t.Fatal("not signed in after MFA")
	}
}

// TestMFAStepSendsOldTokenAndRotates: when another account signs in with MFA,
// the MFA step carries the browser's old sso_token (so Chabi ends that shared
// sign-in) and the session ID changes.
func TestMFAStepSendsOldTokenAndRotates(t *testing.T) {
	a := newTestApp(t)
	b := a.signIn("ada@example.com", "chso_token1")

	a.fake.script(errAnswer(400, "login_required"))
	f := formOf(t, b.get(authQuery(redirectB, "prompt", "login")))
	a.fake.script(mfaAnswer("mfa_tok_2"))
	res := b.post("/login", url.Values{"request": {f.request}, "csrf": {f.csrf}, "email": {"bob@example.com"}, "password": {testPassword}})
	f2 := formOf(t, res)
	before := b.clone()

	a.fake.script(okAnswer(redirectB, "chso_token2"))
	res = b.post("/mfa", url.Values{"request": {f2.request}, "csrf": {f2.csrf}, "code": {"123456"}})
	wantRedirect(t, res, okRedirectTo(redirectB))
	c := a.fake.last()
	if c.Body["mfa_token"] != "mfa_tok_2" || c.Body["sso_token"] != "chso_token1" {
		t.Fatalf("MFA call did not carry the old sso_token: %+v", c.Body)
	}
	if b.cookies[DefaultCookieName] == before.cookies[DefaultCookieName] {
		t.Fatal("session ID did not change at the MFA step")
	}
	if strings.Contains(bodyOf(t, before.get("/")), "Signed in as") {
		t.Fatal("old cookie still finds the account")
	}
	if !strings.Contains(bodyOf(t, b.get("/")), "Signed in as bob@example.com") {
		t.Fatal("new cookie does not find the new account")
	}
}

func TestWrongPasswordShowsFormWithNewRequest(t *testing.T) {
	a := newTestApp(t)
	b := a.browser()
	f := formOf(t, b.get(authQuery(redirectA)))
	a.fake.script(errAnswer(401, "invalid_credentials"))
	res := b.post("/login", url.Values{"request": {f.request}, "csrf": {f.csrf}, "email": {"ada@example.com"}, "password": {"wrong"}})
	body := bodyOf(t, res)
	if !strings.Contains(body, `type="password"`) || !strings.Contains(body, "not right") {
		t.Fatalf("no form again: %s", body)
	}
	f2 := formOf(t, res)
	if f2.request == f.request {
		t.Fatal("request ID reused")
	}
	a.fake.script(okAnswer(redirectA, "chso_token1"))
	res = b.post("/login", url.Values{"request": {f2.request}, "csrf": {f2.csrf}, "email": {"ada@example.com"}, "password": {testPassword}})
	wantRedirect(t, res, okRedirectTo(redirectA))
	if a.fake.last().Body["redirect_uri"] != redirectA {
		t.Fatal("parameters changed")
	}
}

func TestCSRFRequired(t *testing.T) {
	a := newTestApp(t)
	type setup func() (*browser, string, url.Values)
	cases := map[string]setup{
		"/login": func() (*browser, string, url.Values) {
			b := a.browser()
			f := formOf(t, b.get(authQuery(redirectA)))
			return b, "/login", url.Values{"request": {f.request}, "email": {"ada@example.com"}, "password": {testPassword}}
		},
		"/mfa": func() (*browser, string, url.Values) {
			b := a.browser()
			f := formOf(t, b.get(authQuery(redirectA)))
			a.fake.script(mfaAnswer("mfa_tok_1"))
			f2 := formOf(t, b.post("/login", url.Values{"request": {f.request}, "csrf": {f.csrf}, "email": {"ada@example.com"}, "password": {testPassword}}))
			return b, "/mfa", url.Values{"request": {f2.request}, "code": {"123456"}}
		},
		"/logout": func() (*browser, string, url.Values) {
			b := a.signIn("ada@example.com", "chso_token1")
			return b, "/logout", url.Values{}
		},
	}
	for name, mk := range cases {
		for _, csrf := range []string{"", "wrong-token"} {
			b, path, v := mk()
			if csrf != "" {
				v.Set("csrf", csrf)
			}
			n := a.fake.count()
			res := b.post(path, v)
			if res.StatusCode != http.StatusForbidden {
				t.Errorf("%s csrf=%q: got %d", name, csrf, res.StatusCode)
			}
			wantNoRedirect(t, res)
			if a.fake.count() != n {
				t.Errorf("%s csrf=%q: Chabi was called", name, csrf)
			}
		}
	}
}

func TestRedirectOnlyToChabisAnswer(t *testing.T) {
	bad := []string{
		"https://evil.example/callback?code=chc_code1",
		redirectA + "x?code=chc_code1",
		redirectA + "/../evil?code=chc_code1",
		redirectA + "?code=chc_code1#x",
		redirectA,
		"",
	}
	for _, to := range bad {
		ans := func(sso string) fakeAnswer {
			d := map[string]any{"code": "chc_code1", "redirect_uri": redirectA, "redirect_to": to}
			if sso != "" {
				d["sso_token"] = sso
			}
			j, _ := json.Marshal(map[string]any{"data": d, "meta": map[string]any{}})
			return fakeAnswer{200, string(j)}
		}
		a := newTestApp(t)
		// After a sign-in.
		b := a.browser()
		f := formOf(t, b.get(authQuery(redirectA)))
		a.fake.script(ans("chso_token1"))
		res := b.post("/login", url.Values{"request": {f.request}, "csrf": {f.csrf}, "email": {"ada@example.com"}, "password": {testPassword}})
		wantNoRedirect(t, res)
		if res.StatusCode < 400 {
			t.Errorf("%q after sign-in: got %d", to, res.StatusCode)
		}
		// Silent.
		a.fake.script(ans(""))
		res = b.get(authQuery(redirectA))
		wantNoRedirect(t, res)
		if res.StatusCode < 400 {
			t.Errorf("%q silent: got %d", to, res.StatusCode)
		}
	}
}

func TestTwoTabs(t *testing.T) {
	a := newTestApp(t)
	b := a.browser()
	tab1 := formOf(t, b.get(authQuery(redirectA)))
	tab2 := formOf(t, b.get(authQuery(redirectB)))
	if tab1.request == tab2.request {
		t.Fatal("one request ID for two requests")
	}

	a.fake.script(okAnswer(redirectA, "chso_token1"))
	res := b.post("/login", url.Values{"request": {tab1.request}, "csrf": {tab1.csrf}, "email": {"ada@example.com"}, "password": {testPassword}})
	wantRedirect(t, res, okRedirectTo(redirectA))
	if a.fake.last().Body["redirect_uri"] != redirectA {
		t.Fatal("tab 1 sent the wrong request")
	}

	// Tab 2's page is from before the sign-in rotated the session: it is
	// shown again, for the same request, and nothing is sent.
	n := a.fake.count()
	res = b.post("/login", url.Values{"request": {tab2.request}, "csrf": {tab2.csrf}, "email": {"ada@example.com"}, "password": {testPassword}})
	if res.StatusCode != http.StatusForbidden || a.fake.count() != n {
		t.Fatalf("stale page: got %d, calls %d", res.StatusCode, a.fake.count()-n)
	}
	again := formOf(t, res)
	if again.request != tab2.request {
		t.Fatal("stale page lost its request")
	}

	a.fake.script(okAnswer(redirectB, "chso_token2"))
	res = b.post("/login", url.Values{"request": {again.request}, "csrf": {again.csrf}, "email": {"ada@example.com"}, "password": {testPassword}})
	wantRedirect(t, res, okRedirectTo(redirectB))
	if a.fake.last().Body["redirect_uri"] != redirectB {
		t.Fatal("tab 2 sent the wrong request")
	}
}

func TestReplayedRequestRefused(t *testing.T) {
	a := newTestApp(t)
	b := a.browser()
	f := formOf(t, b.get(authQuery(redirectA)))
	v := url.Values{"request": {f.request}, "csrf": {f.csrf}, "email": {"ada@example.com"}, "password": {testPassword}}
	a.fake.script(okAnswer(redirectA, "chso_token1"))
	wantRedirect(t, b.post("/login", v), okRedirectTo(redirectA))
	n := a.fake.count()

	// The same form again (the back button), with its old CSRF token.
	res := b.post("/login", v)
	wantNoRedirect(t, res)
	if res.StatusCode < 400 || strings.Contains(bodyOf(t, res), `type="password"`) {
		t.Fatalf("replay: got %d", res.StatusCode)
	}
	// And with the current CSRF token.
	v.Set("csrf", formOf(t, b.get("/")).csrf)
	res = b.post("/login", v)
	wantNoRedirect(t, res)
	if res.StatusCode != 400 {
		t.Fatalf("replay with current CSRF: got %d", res.StatusCode)
	}
	if a.fake.count() != n {
		t.Fatal("Chabi was called again")
	}
}

func TestLogoutFailureKeepsToken(t *testing.T) {
	a := newTestApp(t)
	b := a.signIn("ada@example.com", "chso_token1")
	f := formOf(t, b.get("/"))

	a.fake.script(fakeAnswer{503, "unavailable"})
	res := b.post("/logout", url.Values{"csrf": {f.csrf}})
	if !strings.Contains(bodyOf(t, res), "Sign-out did not finish; try again") {
		t.Fatalf("got %d: %s", res.StatusCode, bodyOf(t, res))
	}
	if c := a.fake.last(); c.Path != "/api/v1/sso/logout" || c.Body["sso_token"] != "chso_token1" {
		t.Fatalf("call %+v", c)
	}
	page := b.get("/")
	if !strings.Contains(bodyOf(t, page), "Signed in as ada@example.com") {
		t.Fatal("account lost after a failed sign-out")
	}

	a.fake.script(fakeAnswer{204, ""})
	res = b.post("/logout", url.Values{"csrf": {formOf(t, page).csrf}})
	if !strings.Contains(bodyOf(t, res), "Signed out everywhere") {
		t.Fatalf("got %d: %s", res.StatusCode, bodyOf(t, res))
	}
	if a.fake.last().Body["sso_token"] != "chso_token1" {
		t.Fatal("second attempt did not send the token")
	}
	if strings.Contains(bodyOf(t, b.get("/")), "Signed in as") {
		t.Fatal("still signed in")
	}
}

func TestNoTokenLeaks(t *testing.T) {
	a := newTestApp(t)
	b := a.browser()
	b.get("/style.css")
	f := formOf(t, b.get(authQuery(redirectA)))
	a.fake.script(mfaAnswer("mfa_tok_1"))
	f = formOf(t, b.post("/login", url.Values{"request": {f.request}, "csrf": {f.csrf}, "email": {"ada@example.com"}, "password": {testPassword}}))
	a.fake.script(okAnswer(redirectA, "chso_token1"))
	wantRedirect(t, b.post("/mfa", url.Values{"request": {f.request}, "csrf": {f.csrf}, "code": {"123456"}}), okRedirectTo(redirectA))
	a.fake.script(okAnswer(redirectB, ""))
	wantRedirect(t, b.get(authQuery(redirectB)), okRedirectTo(redirectB))
	a.fake.script(errAnswer(400, "login_required"))
	f = formOf(t, b.get(authQuery(redirectB, "prompt", "login")))
	a.fake.script(errAnswer(401, "invalid_credentials"))
	b.post("/login", url.Values{"request": {f.request}, "csrf": {f.csrf}, "email": {"ada@example.com"}, "password": {testPassword}})
	f = formOf(t, b.get("/"))
	a.fake.script(fakeAnswer{503, "unavailable"})
	b.post("/logout", url.Values{"csrf": {f.csrf}})
	a.fake.script(fakeAnswer{204, ""})
	b.post("/logout", url.Values{"csrf": {f.csrf}})
	b.get("/nope")

	secrets := []string{"chso_", testPassword, testClientSecret, "mfa_tok_1"}
	a.mu.Lock()
	defer a.mu.Unlock()
	for i, res := range a.responses {
		var all strings.Builder
		all.WriteString(a.bodies[i])
		for k, vs := range res.Header {
			all.WriteString(k + ": " + strings.Join(vs, ",") + "\n")
		}
		for _, s := range secrets {
			if strings.Contains(all.String(), s) {
				t.Errorf("response %d (%d) contains %q", i, res.StatusCode, s)
			}
		}
		for k, v := range map[string]string{
			"X-Frame-Options":         "DENY",
			"Content-Security-Policy": "default-src 'none'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'",
			"Referrer-Policy":         "no-referrer",
			"Cache-Control":           "no-store",
		} {
			if res.Header.Get(k) != v {
				t.Errorf("response %d: %s = %q", i, k, res.Header.Get(k))
			}
		}
	}
	logs := a.logs.String()
	for _, s := range secrets {
		if strings.Contains(logs, s) {
			t.Errorf("log contains %q", s)
		}
	}
	for _, want := range []string{"route=/login status=200 chabi_code=mfa_required", "route=/logout status=502 chabi_code=unexpected_response"} {
		if !strings.Contains(logs, want) {
			t.Errorf("log lacks %q:\n%s", want, logs)
		}
	}
	for _, line := range strings.Split(strings.TrimSpace(logs), "\n") {
		if !regexp.MustCompile(`^route=\S+ status=\d+ chabi_code=\S*$`).MatchString(line) {
			t.Errorf("log line carries more than route, status and code: %q", line)
		}
	}
	a.fake.mu.Lock()
	defer a.fake.mu.Unlock()
	if len(a.fake.calls) != 7 {
		t.Errorf("%d calls", len(a.fake.calls))
	}
	for i, c := range a.fake.calls {
		if !c.HasBasic || c.User != testClientID || c.Pass != testClientSecret {
			t.Errorf("call %d without the sign-in app's Basic auth", i)
		}
		if c.Origin != "" {
			t.Errorf("call %d sent Origin %q", i, c.Origin)
		}
		for _, k := range []string{"sign_in_client_id", "sign_in_client_secret"} {
			if _, ok := c.Body[k]; ok {
				t.Errorf("call %d has %s in the body", i, k)
			}
		}
	}
}

// TestIdleDropEndsSharedSignIn: a browser dropped for being idle loses its
// "Sign out everywhere" button, so the sign-in app ends its shared sign-in at
// Chabi itself. A browser with no account causes no call.
func TestIdleDropEndsSharedSignIn(t *testing.T) {
	for _, via := range []string{"sweep", "return"} {
		t.Run(via, func(t *testing.T) {
			a := newTestApp(t)
			now := time.Now()
			a.srv.sessions.now = func() time.Time { return now }

			// Only a browser without an account goes idle: no call.
			a.browser().get(authQuery(redirectA))
			now = now.Add(IdleLife + time.Second)
			a.browser().get(authQuery(redirectA))
			a.srv.bg.Wait()
			if n := a.fake.count(); n != 0 {
				t.Fatalf("%d calls for a browser without an account", n)
			}

			b := a.signIn("ada@example.com", "chso_idle1")
			n := a.fake.count()
			now = now.Add(IdleLife + time.Second)
			a.fake.script(fakeAnswer{204, ""})
			var page string
			if via == "sweep" {
				a.browser().get(authQuery(redirectB)) // a new browser sweeps idle ones
				page = bodyOf(t, b.get("/"))
			} else {
				page = bodyOf(t, b.get("/")) // the idle browser comes back
			}
			a.srv.bg.Wait()
			if strings.Contains(page, "Signed in as") {
				t.Fatal("idle browser still signed in")
			}
			a.fake.mu.Lock()
			calls := append([]fakeCall(nil), a.fake.calls[n:]...)
			a.fake.mu.Unlock()
			if len(calls) != 1 || calls[0].Path != "/api/v1/sso/logout" || calls[0].Body["sso_token"] != "chso_idle1" ||
				calls[0].User != testClientID || calls[0].Pass != testClientSecret {
				t.Fatalf("want one logout with the idle browser's token, got %+v", calls)
			}
			if strings.Contains(a.logs.String(), "chso_idle1") {
				t.Fatal("token logged")
			}
		})
	}
}

// TestPagesSayNotReady: the heading area of every page says "not ready".
func TestPagesSayNotReady(t *testing.T) {
	a := newTestApp(t)
	b := a.browser()
	for _, res := range []*http.Response{b.get("/"), b.get(authQuery(redirectA)), b.get("/authorize")} {
		if m := headerRE.FindStringSubmatch(bodyOf(t, res)); m == nil || !strings.Contains(m[1], "(not ready)") {
			t.Errorf("heading area lacks \"not ready\": %s", bodyOf(t, res))
		}
	}
}

var headerRE = regexp.MustCompile(`(?s)<header>(.*?)</header>`)

func TestTokenIsSealed(t *testing.T) {
	a := newTestApp(t)
	b := a.signIn("ada@example.com", "chso_token1")
	a.srv.sessions.mu.Lock()
	br := a.srv.sessions.m[b.cookies[DefaultCookieName]]
	acct := br.account
	a.srv.sessions.mu.Unlock()
	if acct == nil || bytes.Contains(acct.SealedToken, []byte("chso_")) {
		t.Fatalf("token stored in the clear: %+v", acct)
	}
	if tok, err := a.srv.sealer.Open(acct.SealedToken); err != nil || tok != "chso_token1" {
		t.Fatalf("sealed token does not open: %v", err)
	}
	if acct.ExpiresAt.IsZero() {
		t.Fatal("sso_expires_at not kept")
	}
}

func TestMissingConfigRefusesToStart(t *testing.T) {
	good := config{
		Addr:         "127.0.0.1:0",
		ChabiURL:     "http://127.0.0.1:1",
		ClientID:     testClientID,
		ClientSecret: testClientSecret,
		TokenKey:     base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)),
		Cookie:       DefaultCookieName,
	}
	cases := map[string]func(c *config){
		"no SIGNIN_TOKEN_KEY":    func(c *config) { c.TokenKey = "" },
		"short key":              func(c *config) { c.TokenKey = base64.StdEncoding.EncodeToString([]byte("short")) },
		"no CHABI_URL":           func(c *config) { c.ChabiURL = "" },
		"no client ID":           func(c *config) { c.ClientID = "" },
		"no client secret":       func(c *config) { c.ClientSecret = "" },
		"cookie without __Host-": func(c *config) { c.Cookie = "signin" },
	}
	for name, change := range cases {
		c := good
		change(&c)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := run(ctx, c, log.New(io.Discard, "", 0)); err == nil {
			t.Errorf("%s: run started", name)
		}
	}
	// The good configuration starts and stops when the context ends.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := run(ctx, good, log.New(io.Discard, "", 0)); err != nil {
		t.Fatalf("good config: %v", err)
	}
}
