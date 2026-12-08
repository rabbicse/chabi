package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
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

	"github.com/rabbicse/chabi/src/jwt"
)

const (
	testIssuer   = "https://chabi.example"
	testClientID = "app_a"
	testSecret   = "sec-SECRET-app-a"
	testOrigin   = "https://localhost:4001"
	testSignin   = "https://signin.example"
	testCookie   = "__Host-app-a"
	testEmail    = "ada@example.com"
	testSubject  = "usr_ada"
)

var (
	keyOnce sync.Once
	testKey *rsa.PrivateKey
)

func signingKey(t *testing.T) *rsa.PrivateKey {
	keyOnce.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		testKey = k
	})
	return testKey
}

// fakeChabi signs tokens with jwt.Signer, serves their JWKS, and records every
// call except the JWKS fetches.
type fakeChabi struct {
	t      *testing.T
	srv    *httptest.Server
	signer jwt.Signer

	mu       sync.Mutex
	calls    []fakeCall
	issued   []string // every token handed out, for the leak check
	n        int
	token    func(form url.Values) (int, string) // the token endpoint's answer
	userinfo int
	logout   int
}

type fakeCall struct {
	Method   string
	Path     string
	Form     url.Values
	Body     string
	User     string
	Pass     string
	HasBasic bool
	Bearer   string
}

func newFake(t *testing.T) *fakeChabi {
	f := &fakeChabi{t: t, signer: jwt.Signer{Key: signingKey(t), KeyID: "k1"}, userinfo: 200, logout: 204}
	jwks, _ := json.Marshal(jwt.JWKS{Keys: []jwt.JWK{jwt.PublicJWK("k1", &f.signer.Key.PublicKey)}})
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/jwks.json" {
			w.Header().Set("Content-Type", "application/json")
			w.Write(jwks)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		c := fakeCall{Method: r.Method, Path: r.URL.Path, Body: string(raw)}
		c.User, c.Pass, c.HasBasic = r.BasicAuth()
		if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
			c.Bearer = strings.TrimPrefix(h, "Bearer ")
		}
		if r.Header.Get("Content-Type") == "application/x-www-form-urlencoded" {
			c.Form, _ = url.ParseQuery(string(raw))
		}
		f.mu.Lock()
		f.calls = append(f.calls, c)
		tok, ui, lo := f.token, f.userinfo, f.logout
		f.mu.Unlock()
		switch {
		case r.Method == "POST" && r.URL.Path == "/api/v1/oauth/token":
			if tok == nil {
				t.Errorf("fake: unexpected token call")
				w.WriteHeader(500)
				return
			}
			status, body := tok(c.Form)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			io.WriteString(w, body)
		case r.Method == "GET" && r.URL.Path == "/api/v1/oauth/userinfo":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(ui)
			if ui == 200 {
				fmt.Fprintf(w, `{"sub":%q,"email":%q}`, testSubject, testEmail)
			} else {
				io.WriteString(w, `{"error":{"code":"invalid_token","message":"m"},"meta":{}}`)
			}
		case r.Method == "POST" && r.URL.Path == "/api/v1/auth/logout":
			w.WriteHeader(lo)
			if lo != 204 {
				io.WriteString(w, `{"error":{"code":"internal_error","message":"m"},"meta":{}}`)
			}
		default:
			t.Errorf("fake: unexpected call %s %s", r.Method, r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeChabi) setToken(fn func(url.Values) (int, string)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.token = fn
}

func (f *fakeChabi) set(userinfo, logout int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.userinfo, f.logout = userinfo, logout
}

func (f *fakeChabi) callsTo(path string) []fakeCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []fakeCall
	for _, c := range f.calls {
		if c.Path == path {
			out = append(out, c)
		}
	}
	return out
}

func (f *fakeChabi) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakeChabi) tokenCalls() int { return len(f.callsTo("/api/v1/oauth/token")) }

// tokenSet is what the fake puts in a token answer.
type tokenSet struct {
	nonce    string
	idAud    string
	idIssuer string
	idUse    string
	atAud    string
	noID     bool
}

// tokens signs a new access token, ID token and refresh token and returns the
// RFC 6749 answer.
func (f *fakeChabi) tokens(ts tokenSet) (int, string) {
	f.mu.Lock()
	f.n++
	n := f.n
	f.mu.Unlock()
	now := time.Now()
	exp := now.Add(15 * time.Minute).Unix()
	atAud, idUse := ts.atAud, ts.idUse
	if atAud == "" {
		atAud = testClientID
	}
	if idUse == "" {
		idUse = jwt.UseID
	}
	access, err := f.signer.Sign(jwt.Claims{Issuer: testIssuer, Subject: testSubject, Audience: jwt.Audience{atAud},
		ExpiresAt: exp, IssuedAt: now.Unix(), ID: fmt.Sprintf("at-%d", n), ClientID: testClientID, Email: testEmail,
		TokenUse: jwt.UseAccess})
	if err != nil {
		f.t.Fatal(err)
	}
	aud, iss := ts.idAud, ts.idIssuer
	if aud == "" {
		aud = testClientID
	}
	if iss == "" {
		iss = testIssuer
	}
	id, err := f.signer.Sign(jwt.Claims{Issuer: iss, Subject: testSubject, Audience: jwt.Audience{aud},
		ExpiresAt: exp, IssuedAt: now.Unix(), Email: testEmail, TokenUse: idUse, Nonce: ts.nonce})
	if err != nil {
		f.t.Fatal(err)
	}
	refresh := fmt.Sprintf("chr_refresh-SECRET-%d", n)
	answer := map[string]any{"access_token": access, "token_type": "Bearer", "expires_in": 900,
		"refresh_token": refresh, "refresh_expires_in": 86400, "session_id": "ses_1", "scope": "openid email"}
	f.mu.Lock()
	f.issued = append(f.issued, access, refresh)
	if !ts.noID {
		answer["id_token"] = id
		f.issued = append(f.issued, id)
	}
	f.mu.Unlock()
	b, _ := json.Marshal(answer)
	return 200, string(b)
}

func (f *fakeChabi) secrets() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string{testSecret}, f.issued...)
}

// testApp is the web app under test with everything it answered.
type testApp struct {
	t    *testing.T
	fake *fakeChabi
	h    http.Handler
	logs *bytes.Buffer

	mu        sync.Mutex
	responses []*http.Response
	bodies    []string
}

func testConfig(chabiURL string) config {
	return config{
		Name: "App A", Origin: testOrigin, ClientID: testClientID, ClientSecret: testSecret,
		Cookie: testCookie, SigninURL: testSignin, ChabiURL: chabiURL, Issuer: testIssuer,
		OtherAppURL: "https://localhost:4002/",
	}
}

func newTestApp(t *testing.T) *testApp {
	f := newFake(t)
	logs := &bytes.Buffer{}
	s, err := newServer(testConfig(f.srv.URL), log.New(logs, "", 0), f.srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	return &testApp{t: t, fake: f, h: s.handler(), logs: logs}
}

// browser keeps cookies the way a browser would for one origin.
type browser struct {
	app     *testApp
	cookies map[string]string
}

func (a *testApp) browser() *browser { return &browser{app: a, cookies: map[string]string{}} }

func (b *browser) clone() *browser {
	c := &browser{app: b.app, cookies: map[string]string{}}
	for k, v := range b.cookies {
		c.cookies[k] = v
	}
	return c
}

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
	return b.do(httptest.NewRequest("GET", testOrigin+path, nil))
}

func (b *browser) post(path string, form url.Values) *http.Response {
	r := httptest.NewRequest("POST", testOrigin+path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return b.do(r)
}

func bodyOf(res *http.Response) string {
	b, _ := io.ReadAll(res.Body)
	res.Body = io.NopCloser(bytes.NewReader(b))
	return string(b)
}

var csrfRE = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func (b *browser) csrf() string {
	b.app.t.Helper()
	m := csrfRE.FindStringSubmatch(bodyOf(b.get("/")))
	if m == nil {
		b.app.t.Fatal("no CSRF token on the page")
	}
	return m[1]
}

// login runs GET /login and returns the authorization request's parameters.
func (b *browser) login(query string) url.Values {
	t := b.app.t
	t.Helper()
	res := b.get("/login" + query)
	loc := res.Header.Get("Location")
	if res.StatusCode != http.StatusSeeOther || !strings.HasPrefix(loc, testSignin+"/authorize?") {
		t.Fatalf("login: %d %q: %s", res.StatusCode, loc, bodyOf(res))
	}
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatal(err)
	}
	return u.Query()
}

func callbackPath(state, code, iss string) string {
	q := url.Values{"state": {state}}
	if code != "" {
		q.Set("code", code)
	}
	if iss != "" {
		q.Set("iss", iss)
	}
	return "/callback?" + q.Encode()
}

// signIn signs b in, with the fake answering the code with ts (nonce filled in).
func (b *browser) signIn(ts tokenSet) *http.Response {
	t := b.app.t
	t.Helper()
	q := b.login("")
	if ts.nonce == "" {
		ts.nonce = q.Get("nonce")
	}
	b.app.fake.setToken(func(url.Values) (int, string) { return b.app.fake.tokens(ts) })
	return b.get(callbackPath(q.Get("state"), "chc_code-SECRET", testIssuer))
}

func (b *browser) mustSignIn() {
	t := b.app.t
	t.Helper()
	res := b.signIn(tokenSet{})
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/" {
		t.Fatalf("callback: %d %q: %s", res.StatusCode, res.Header.Get("Location"), bodyOf(res))
	}
	if !strings.Contains(bodyOf(b.get("/")), "Signed in as "+testEmail) {
		t.Fatal("not signed in after callback")
	}
}

func wantNoRedirect(t *testing.T, res *http.Response) {
	t.Helper()
	if res.Header.Get("Location") != "" || (res.StatusCode >= 300 && res.StatusCode < 400) {
		t.Fatalf("redirected: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
}

// wantRefused checks an error page and that b is not signed in.
func wantRefused(t *testing.T, b *browser, res *http.Response) {
	t.Helper()
	wantNoRedirect(t, res)
	if res.StatusCode < 400 || !strings.Contains(bodyOf(res), "Sign-in did not finish") {
		t.Fatalf("want an error page, got %d: %s", res.StatusCode, bodyOf(res))
	}
	page := bodyOf(b.get("/"))
	if strings.Contains(page, "Signed in as") || !strings.Contains(page, "Signed out") {
		t.Fatalf("a session started: %s", page)
	}
}

func s256(v string) string {
	h := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func TestLoginRedirectCarriesPKCEStateNonce(t *testing.T) {
	a := newTestApp(t)
	b := a.browser()
	q := b.login("?prompt=login")
	want := map[string]string{"client_id": testClientID, "redirect_uri": testOrigin + "/callback",
		"response_type": "code", "scope": "openid email", "code_challenge_method": "S256", "prompt": "login"}
	for k, v := range want {
		if q.Get(k) != v {
			t.Errorf("%s: got %q, want %q", k, q.Get(k), v)
		}
	}
	for k, v := range q {
		if len(v) != 1 {
			t.Errorf("%s repeated", k)
		}
		if _, ok := want[k]; !ok && k != "state" && k != "nonce" && k != "code_challenge" {
			t.Errorf("unexpected parameter %s", k)
		}
	}
	for _, k := range []string{"state", "nonce", "code_challenge"} {
		if len(q.Get(k)) < 43 {
			t.Errorf("%s too short: %q", k, q.Get(k))
		}
	}
	if q.Get("state") == q.Get("nonce") {
		t.Error("state equals nonce")
	}
	if b.cookies[testCookie] == "" {
		t.Fatal("no pre-session cookie")
	}

	// prompt is optional, and only login or none.
	q2 := b.login("")
	if _, ok := q2["prompt"]; ok {
		t.Error("prompt sent without being asked")
	}
	if q3 := b.login("?prompt=none"); q3.Get("prompt") != "none" {
		t.Error("prompt=none not passed on")
	}
	res := b.get("/login?prompt=consent")
	wantNoRedirect(t, res)
	if res.StatusCode != 400 {
		t.Errorf("prompt=consent: got %d", res.StatusCode)
	}

	// Random per call, also across browsers.
	q4 := a.browser().login("")
	seen := map[string]bool{}
	for _, x := range []url.Values{q, q2, q4} {
		for _, k := range []string{"state", "nonce", "code_challenge"} {
			if seen[x.Get(k)] {
				t.Errorf("%s repeated across calls", k)
			}
			seen[x.Get(k)] = true
		}
	}

	// The code challenge is the S256 of the verifier sent with the code.
	a.fake.setToken(func(url.Values) (int, string) { return a.fake.tokens(tokenSet{nonce: q.Get("nonce")}) })
	res = b.get(callbackPath(q.Get("state"), "chc_code1", testIssuer))
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("callback: %d %s", res.StatusCode, bodyOf(res))
	}
	v := a.fake.callsTo("/api/v1/oauth/token")[0].Form.Get("code_verifier")
	if len(v) < 43 || len(v) > 128 || s256(v) != q.Get("code_challenge") {
		t.Fatalf("code_verifier %q does not match code_challenge %q", v, q.Get("code_challenge"))
	}
}

func TestCallbackHappyPath(t *testing.T) {
	a := newTestApp(t)
	b := a.browser()
	q := b.login("")
	pre := b.clone()
	a.fake.setToken(func(url.Values) (int, string) { return a.fake.tokens(tokenSet{nonce: q.Get("nonce")}) })
	res := b.get(callbackPath(q.Get("state"), "chc_code1", testIssuer))
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/" {
		t.Fatalf("callback: %d %q: %s", res.StatusCode, res.Header.Get("Location"), bodyOf(res))
	}
	page := bodyOf(b.get("/"))
	for _, s := range []string{"Signed in as " + testEmail, "<h1>App A</h1>", "Check with Chabi", "Refresh tokens",
		"Sign out of App A", "Sign in again", "Not ready: single sign-on is still being built and has not been independently reviewed."} {
		if !strings.Contains(page, s) {
			t.Errorf("page lacks %q", s)
		}
	}

	calls := a.fake.callsTo("/api/v1/oauth/token")
	if len(calls) != 1 {
		t.Fatalf("%d token calls", len(calls))
	}
	c := calls[0]
	if !c.HasBasic || c.User != testClientID || c.Pass != testSecret {
		t.Errorf("token call auth: %q %q %v", c.User, c.Pass, c.HasBasic)
	}
	if c.Form.Get("grant_type") != "authorization_code" || c.Form.Get("code") != "chc_code1" ||
		c.Form.Get("redirect_uri") != testOrigin+"/callback" || c.Form.Get("code_verifier") == "" {
		t.Errorf("token call form: %v", c.Form)
	}
	if c.Form.Has("client_secret") {
		t.Error("client secret in the form")
	}

	// The session ID changed at sign-in; the pre-session cookie finds nothing.
	if b.cookies[testCookie] == pre.cookies[testCookie] {
		t.Fatal("session ID did not change at sign-in")
	}
	if strings.Contains(bodyOf(pre.get("/")), "Signed in as") {
		t.Fatal("the pre-session cookie is signed in")
	}
}

func TestCallbackRefusesUnknownState(t *testing.T) {
	a := newTestApp(t)
	b := a.browser()
	b.login("")
	a.fake.setToken(func(url.Values) (int, string) { return a.fake.tokens(tokenSet{}) })
	wantRefused(t, b, b.get(callbackPath("not-a-state", "chc_code1", testIssuer)))
	// And a browser with no cookie at all.
	c := a.browser()
	wantRefused(t, c, c.get(callbackPath("not-a-state", "chc_code1", testIssuer)))
	if n := a.fake.tokenCalls(); n != 0 {
		t.Fatalf("%d token calls", n)
	}
}

func TestCallbackRefusesReusedState(t *testing.T) {
	a := newTestApp(t)
	b := a.browser()
	q := b.login("")
	// The first use fails at Chabi; the state is used up anyway.
	a.fake.setToken(func(url.Values) (int, string) { return 400, `{"error":"invalid_grant"}` })
	wantRefused(t, b, b.get(callbackPath(q.Get("state"), "chc_code1", testIssuer)))
	a.fake.setToken(func(url.Values) (int, string) { return a.fake.tokens(tokenSet{nonce: q.Get("nonce")}) })
	wantRefused(t, b, b.get(callbackPath(q.Get("state"), "chc_code1", testIssuer)))
	if n := a.fake.tokenCalls(); n != 1 {
		t.Fatalf("%d token calls, want 1", n)
	}

	// After a successful sign-in, the same callback again is refused too.
	c := a.browser()
	q = c.login("")
	ok := callbackPath(q.Get("state"), "chc_code2", testIssuer)
	if res := c.get(ok); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("callback: %d %s", res.StatusCode, bodyOf(res))
	}
	cookie := c.cookies[testCookie]
	res := c.get(ok)
	wantNoRedirect(t, res)
	if res.StatusCode != 400 || c.cookies[testCookie] != cookie {
		t.Fatalf("reused state: %d, cookie changed %v", res.StatusCode, c.cookies[testCookie] != cookie)
	}
	if n := a.fake.tokenCalls(); n != 2 {
		t.Fatalf("%d token calls, want 2", n)
	}
}

func TestCallbackRefusesOtherBrowsersState(t *testing.T) {
	a := newTestApp(t)
	victim := a.browser()
	q := victim.login("")
	attacker := a.browser()
	attacker.login("")
	a.fake.setToken(func(url.Values) (int, string) { return a.fake.tokens(tokenSet{nonce: q.Get("nonce")}) })
	wantRefused(t, attacker, attacker.get(callbackPath(q.Get("state"), "chc_code1", testIssuer)))
	if n := a.fake.tokenCalls(); n != 0 {
		t.Fatalf("%d token calls", n)
	}
	// The browser that started it can still finish.
	if res := victim.get(callbackPath(q.Get("state"), "chc_code1", testIssuer)); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("owner's callback: %d %s", res.StatusCode, bodyOf(res))
	}
}

func TestCallbackRefusesWrongIss(t *testing.T) {
	a := newTestApp(t)
	a.fake.setToken(func(url.Values) (int, string) { return a.fake.tokens(tokenSet{}) })
	for _, iss := range []string{"https://evil.example", "", testIssuer + "/"} {
		b := a.browser()
		q := b.login("")
		wantRefused(t, b, b.get(callbackPath(q.Get("state"), "chc_code1", iss)))
	}
	// An error answer is checked for iss first (RFC 9207): a wrong issuer is
	// refused as such, and its error code is not shown.
	b := a.browser()
	q := b.login("")
	res := b.get("/callback?" + url.Values{"error": {"access_denied"}, "state": {q.Get("state")}, "iss": {"https://evil.example"}}.Encode())
	wantRefused(t, b, res)
	if body := bodyOf(res); !strings.Contains(body, "wrong_issuer") || strings.Contains(body, "access_denied") {
		t.Errorf("want the wrong-issuer refusal: %s", body)
	}
	if n := a.fake.tokenCalls(); n != 0 {
		t.Fatalf("%d token calls", n)
	}
}

// TestPagesSayNotReady: the heading area of every page says "not ready".
func TestPagesSayNotReady(t *testing.T) {
	a := newTestApp(t)
	b := a.browser()
	for _, path := range []string{"/", "/callback?state=nope"} {
		body := bodyOf(b.get(path))
		if m := headerRE.FindStringSubmatch(body); m == nil || !strings.Contains(m[1], "(not ready)") {
			t.Errorf("%s: heading area lacks \"not ready\": %s", path, body)
		}
	}
}

var headerRE = regexp.MustCompile(`(?s)<header>(.*?)</header>`)

func TestCallbackRefusesWrongNonce(t *testing.T) {
	a := newTestApp(t)
	b := a.browser()
	wantRefused(t, b, b.signIn(tokenSet{nonce: "some-other-nonce"}))
}

func TestCallbackRefusesWrongAudienceIDToken(t *testing.T) {
	a := newTestApp(t)
	b := a.browser()
	wantRefused(t, b, b.signIn(tokenSet{idAud: "app_b"}))
	c := a.browser()
	wantRefused(t, c, c.signIn(tokenSet{idIssuer: "https://evil.example"}))
	d := a.browser()
	wantRefused(t, d, d.signIn(tokenSet{noID: true}))
	// An access token where the ID token belongs.
	e := a.browser()
	wantRefused(t, e, e.signIn(tokenSet{idUse: jwt.UseAccess}))
}

func TestCallbackRefusesWrongAudienceAccessToken(t *testing.T) {
	a := newTestApp(t)
	b := a.browser()
	wantRefused(t, b, b.signIn(tokenSet{atAud: "app_b"}))
}

func TestCallbackErrorParam(t *testing.T) {
	a := newTestApp(t)
	b := a.browser()
	q := b.login("")
	res := b.get("/callback?" + url.Values{"error": {"access_denied"}, "state": {q.Get("state")}, "iss": {testIssuer}}.Encode())
	wantRefused(t, b, res)
	if !strings.Contains(bodyOf(res), "access_denied") {
		t.Errorf("error code not shown: %s", bodyOf(res))
	}

	q = b.login("")
	wantRefused(t, b, b.get(callbackPath(q.Get("state"), "", testIssuer)))

	// An error value that is not a plain code is not shown.
	q = b.login("")
	res = b.get("/callback?" + url.Values{"error": {"<b>x</b>"}, "state": {q.Get("state")}, "iss": {testIssuer}}.Encode())
	wantRefused(t, b, res)
	if strings.Contains(bodyOf(res), "&lt;b&gt;") {
		t.Error("odd error value shown")
	}
	if a.fake.count() != 0 {
		t.Fatalf("Chabi was called %d times", a.fake.count())
	}
}

func TestRefreshAfterRevocation(t *testing.T) {
	a := newTestApp(t)
	b := a.browser()
	b.mustSignIn()
	csrf := b.csrf()
	a.fake.setToken(func(url.Values) (int, string) {
		return 400, `{"error":"invalid_grant","error_description":"x"}`
	})
	res := b.post("/refresh", url.Values{"csrf": {csrf}})
	wantNoRedirect(t, res)
	body := bodyOf(res)
	if !strings.Contains(body, "Refresh failed: signed out") || strings.Contains(body, "Signed in as") {
		t.Fatalf("got %d: %s", res.StatusCode, body)
	}
	if _, ok := b.cookies[testCookie]; ok {
		t.Error("session cookie not cleared")
	}
	c := a.fake.callsTo("/api/v1/oauth/token")
	r := c[len(c)-1]
	if r.Form.Get("grant_type") != "refresh_token" || !strings.HasPrefix(r.Form.Get("refresh_token"), "chr_refresh") ||
		!r.HasBasic || r.User != testClientID || r.Pass != testSecret {
		t.Errorf("refresh call: %+v", r)
	}
	if page := bodyOf(b.get("/")); !strings.Contains(page, "Signed out") || strings.Contains(page, "Signed in as") {
		t.Fatalf("still signed in: %s", page)
	}
}

func TestRefreshRotatesTokens(t *testing.T) {
	a := newTestApp(t)
	b := a.browser()
	b.mustSignIn()
	a.fake.setToken(func(url.Values) (int, string) { return a.fake.tokens(tokenSet{noID: true}) })
	res := b.post("/refresh", url.Values{"csrf": {b.csrf()}})
	if body := bodyOf(res); res.StatusCode != 200 || !strings.Contains(body, "Tokens refreshed") || !strings.Contains(body, "Signed in as") {
		t.Fatalf("got %d: %s", res.StatusCode, body)
	}
	b.post("/check", url.Values{"csrf": {b.csrf()}})
	ui := a.fake.callsTo("/api/v1/oauth/userinfo")
	sec := a.fake.secrets()
	if len(ui) != 1 || ui[0].Bearer != sec[len(sec)-2] {
		t.Fatal("check did not use the new access token")
	}
	// The second refresh sends the new refresh token.
	b.post("/refresh", url.Values{"csrf": {b.csrf()}})
	c := a.fake.callsTo("/api/v1/oauth/token")
	if got := c[len(c)-1].Form.Get("refresh_token"); got != sec[len(sec)-1] {
		t.Fatalf("refresh sent %q, want the rotated token", got)
	}

	// Other failures keep the session and say so.
	a.fake.setToken(func(url.Values) (int, string) { return 503, `{}` })
	res = b.post("/refresh", url.Values{"csrf": {b.csrf()}})
	if body := bodyOf(res); res.StatusCode != http.StatusBadGateway || !strings.Contains(body, "Signed in as") {
		t.Fatalf("got %d: %s", res.StatusCode, body)
	}
}

func TestCheckShowsRefused(t *testing.T) {
	a := newTestApp(t)
	b := a.browser()
	b.mustSignIn()
	res := b.post("/check", url.Values{"csrf": {b.csrf()}})
	if !strings.Contains(bodyOf(res), "Chabi accepted the session") {
		t.Fatalf("got %d: %s", res.StatusCode, bodyOf(res))
	}
	a.fake.set(401, 204)
	res = b.post("/check", url.Values{"csrf": {b.csrf()}})
	body := bodyOf(res)
	if !strings.Contains(body, "Chabi refused the session") || strings.Contains(body, "Chabi accepted") {
		t.Fatalf("got %d: %s", res.StatusCode, body)
	}
	ui := a.fake.callsTo("/api/v1/oauth/userinfo")
	if len(ui) != 2 || ui[1].Method != "GET" || ui[1].Bearer == "" || ui[1].HasBasic {
		t.Fatalf("userinfo calls: %+v", ui)
	}
}

func TestLogoutEndsOnlyThisApp(t *testing.T) {
	a := newTestApp(t)
	b := a.browser()
	b.mustSignIn()

	// A failure keeps the session.
	a.fake.set(200, 503)
	res := b.post("/logout", url.Values{"csrf": {b.csrf()}})
	if body := bodyOf(res); res.StatusCode != http.StatusBadGateway || !strings.Contains(body, "Signed in as") {
		t.Fatalf("got %d: %s", res.StatusCode, body)
	}

	a.fake.set(200, 204)
	res = b.post("/logout", url.Values{"csrf": {b.csrf()}})
	if body := bodyOf(res); res.StatusCode != 200 || !strings.Contains(body, "Signed out") || strings.Contains(body, "Signed in as") {
		t.Fatalf("got %d: %s", res.StatusCode, body)
	}
	if _, ok := b.cookies[testCookie]; ok {
		t.Error("session cookie not cleared")
	}
	calls := a.fake.callsTo("/api/v1/auth/logout")
	c := calls[len(calls)-1]
	var body struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal([]byte(c.Body), &body); err != nil || !strings.HasPrefix(body.RefreshToken, "chr_refresh") ||
		!c.HasBasic || c.User != testClientID || c.Pass != testSecret {
		t.Fatalf("logout call: %+v", c)
	}
}

func TestTokensNeverReachBrowser(t *testing.T) {
	a := newTestApp(t)
	b := a.browser()
	b.mustSignIn()
	b.post("/check", url.Values{"csrf": {b.csrf()}})
	a.fake.setToken(func(url.Values) (int, string) { return a.fake.tokens(tokenSet{}) })
	b.post("/refresh", url.Values{"csrf": {b.csrf()}})
	b.get("/")
	b.post("/logout", url.Values{"csrf": {b.csrf()}})
	// A failed callback too (the nonce does not match the token).
	c := a.browser()
	c.signIn(tokenSet{nonce: "wrong"})

	secrets := a.fake.secrets()
	if len(secrets) < 7 {
		t.Fatalf("only %d secrets issued", len(secrets))
	}
	for _, call := range a.fake.callsTo("/api/v1/oauth/token") {
		if v := call.Form.Get("code_verifier"); v != "" {
			secrets = append(secrets, v)
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for i, res := range a.responses {
		var hdr strings.Builder
		res.Header.Write(&hdr)
		for _, s := range secrets {
			if strings.Contains(a.bodies[i], s) || strings.Contains(hdr.String(), s) {
				t.Errorf("response %d carries a secret: %.24s...", i, s)
			}
		}
	}
	for _, s := range secrets {
		if strings.Contains(a.logs.String(), s) {
			t.Errorf("log carries a secret: %.24s...", s)
		}
	}
	if strings.Contains(a.logs.String(), "chc_code") {
		t.Error("log carries the authorization code")
	}
}

func TestPostRoutesNeedCSRF(t *testing.T) {
	a := newTestApp(t)
	b := a.browser()
	b.mustSignIn()
	other := a.browser()
	other.mustSignIn()
	otherCSRF := other.csrf()
	a.fake.setToken(func(url.Values) (int, string) { return a.fake.tokens(tokenSet{}) })
	n := a.fake.count()
	for _, path := range []string{"/check", "/refresh", "/logout"} {
		for name, form := range map[string]url.Values{
			"none":          {},
			"empty":         {"csrf": {""}},
			"wrong":         {"csrf": {"x"}},
			"other browser": {"csrf": {otherCSRF}},
		} {
			res := b.post(path, form)
			if res.StatusCode != http.StatusForbidden {
				t.Errorf("%s %s: got %d", path, name, res.StatusCode)
			}
		}
		// No session at all.
		if res := a.browser().post(path, url.Values{"csrf": {otherCSRF}}); res.StatusCode != http.StatusForbidden {
			t.Errorf("%s without a session: got %d", path, res.StatusCode)
		}
	}
	if a.fake.count() != n {
		t.Fatal("Chabi was called without a valid CSRF token")
	}
	if !strings.Contains(bodyOf(b.get("/")), "Signed in as") {
		t.Fatal("session ended by a forged post")
	}
}

func TestHeadersAndCookie(t *testing.T) {
	a := newTestApp(t)
	b := a.browser()
	res := b.get("/login")
	var set *http.Cookie
	for _, c := range res.Cookies() {
		if c.Name == testCookie {
			set = c
		}
	}
	if set == nil || !set.Secure || !set.HttpOnly || set.SameSite != http.SameSiteLaxMode || set.Path != "/" || set.Domain != "" {
		t.Fatalf("cookie: %+v", set)
	}
	for _, path := range []string{"/", "/style.css", "/nope", "/callback"} {
		res := b.get(path)
		if res.Header.Get("Content-Security-Policy") == "" || res.Header.Get("X-Frame-Options") != "DENY" {
			t.Errorf("%s: missing security headers", path)
		}
	}
	if res := b.get("/style.css"); res.StatusCode != 200 || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/css") {
		t.Errorf("style.css: %d %q", res.StatusCode, res.Header.Get("Content-Type"))
	}
	page := bodyOf(a.browser().get("/"))
	for _, s := range []string{"<h1>App A</h1>", "Signed out", "Sign in", `href="https://localhost:4002/"`} {
		if !strings.Contains(page, s) {
			t.Errorf("signed-out page lacks %q", s)
		}
	}
}

func TestConfigCheck(t *testing.T) {
	good := testConfig("http://localhost:8080")
	if _, err := newServer(good, log.New(io.Discard, "", 0), nil); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(c *config){
		"no name":         func(c *config) { c.Name = "" },
		"no secret":       func(c *config) { c.ClientSecret = "" },
		"no issuer":       func(c *config) { c.Issuer = "" },
		"plain cookie":    func(c *config) { c.Cookie = "app-a" },
		"origin path":     func(c *config) { c.Origin = "https://localhost:4001/x" },
		"http origin":     func(c *config) { c.Origin = "http://localhost:4001" },
		"bad signin url":  func(c *config) { c.SigninURL = "localhost:4000" },
		"bad chabi url":   func(c *config) { c.ChabiURL = "ftp://x" },
		"half tls":        func(c *config) { c.TLSCert = "cert.pem" },
		"bad other app":   func(c *config) { c.OtherAppURL = "javascript:alert(1)" },
		"cookie with ';'": func(c *config) { c.Cookie = "__Host-a;b" },
	}
	for name, change := range cases {
		c := good
		change(&c)
		if _, err := newServer(c, log.New(io.Discard, "", 0), nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
