package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/jwt"

	"example.com/chabi-fullstack-angular-go/chabi"
)

const (
	testIssuer   = "http://chabi.test"
	testClientID = "app-bff"
	testOrigin   = "http://localhost:3005"
	testSecret   = "0123456789abcdef0123456789abcdef"
	testKID      = "k1"
)

var (
	keyOnce sync.Once
	testKey *rsa.PrivateKey
)

func signingKey(t testing.TB) *rsa.PrivateKey {
	keyOnce.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		testKey = k
	})
	return testKey
}

// clock is a settable time source shared by everything under test.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *clock { return &clock{t: time.Unix(1_800_000_000, 0)} }

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// jwksServer publishes the test key (and any extra JWKs) and counts fetches.
type jwksServer struct {
	*httptest.Server
	fetches atomic.Int32
	down    atomic.Bool // answer 503 instead of the key set
	mu      sync.Mutex
	keys    []jwt.JWK
}

func newJWKS(t testing.TB) *jwksServer {
	j := &jwksServer{}
	jwk := jwt.PublicJWK(testKID, &signingKey(t).PublicKey)
	jwk.Alg = "RS512"
	j.keys = []jwt.JWK{jwk}
	j.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/jwks.json" {
			http.NotFound(w, r)
			return
		}
		j.fetches.Add(1)
		if j.down.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		j.mu.Lock()
		defer j.mu.Unlock()
		json.NewEncoder(w).Encode(jwt.JWKS{Keys: j.keys})
	}))
	t.Cleanup(j.Close)
	return j
}

func (j *jwksServer) add(k jwt.JWK) {
	j.mu.Lock()
	j.keys = append(j.keys, k)
	j.mu.Unlock()
}

// tokenFor returns an access token for a user, valid from the clock's now for
// 15 minutes; edit changes the claims before signing.
func tokenFor(t testing.TB, now time.Time, edit func(*jwt.Claims)) string {
	c := jwt.Claims{Issuer: testIssuer, Subject: "user-ada", Audience: jwt.Audience{testClientID},
		ExpiresAt: now.Add(15 * time.Minute).Unix(), IssuedAt: now.Unix(), SessionID: "sid-ada",
		Email: "ada@example.com", Roles: []string{"writer"}, Permissions: []string{"notes:read", "notes:write"},
		TokenUse: jwt.UseAccess}
	if edit != nil {
		edit(&c)
	}
	return sign(t, jwt.Signer{Key: signingKey(t), KeyID: testKID, Algorithm: jwt.RS512}, c)
}

func sign(t testing.TB, s jwt.Signer, c jwt.Claims) string {
	tok, err := s.Sign(c)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func testConfig(jwksURL string) Config {
	return Config{
		ChabiURL: jwksURL, Issuer: testIssuer, Alg: "RS512", ClientID: testClientID, ClientSecret: "app-secret",
		Transport: "rest", Audiences: []string{testClientID}, AppOrigin: testOrigin,
		SessionSecret: testSecret, CookieName: "chabi-angular-go", RefreshLeeway: 30 * time.Second,
		ListenAddr: "127.0.0.1:0", WebDist: "",
	}
}

// fakeClient is a chabi.Client whose answers the tests set, counting calls.
type fakeClient struct {
	name      string // the transport it claims; "" is rest
	mu        sync.Mutex
	calls     map[string]int
	metas     []chabi.ClientMeta
	logoutCtx context.Context // the context of the last Logout call
	logoutErr error           // and its Err() at the time of the call

	login       func(email, password string) (chabi.Tokens, error)
	loginMFA    func(mfaToken, code string) (chabi.Tokens, error)
	refresh     func(rt string) (chabi.Tokens, error)
	logout      func(rt string) error
	register    func(r chabi.Register) (chabi.User, error)
	introspect  func(tok string) (chabi.Introspection, error)
	me          func(access string) (chabi.Profile, error)
	sessions    func(access string) ([]chabi.Session, error)
	revoke      func(access, id string) error
	mfa         func(access string) (chabi.MFAStatus, error)
	beginTOTP   func(access, password string) (chabi.TOTPSetup, error)
	confirmTOTP func(access, code string) ([]string, error)
}

func newFakeClient() *fakeClient { return &fakeClient{calls: map[string]int{}} }

func (f *fakeClient) count(op string, ctx context.Context, m *chabi.ClientMeta) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls[op]++
	if m != nil {
		f.metas = append(f.metas, *m)
	} else {
		f.metas = append(f.metas, chabi.MetaFrom(ctx))
	}
}

func (f *fakeClient) n(op string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[op]
}

func (f *fakeClient) Name() string {
	if f.name == "" {
		return "rest"
	}
	return f.name
}

func notSet(op string) error {
	return &chabi.Error{Status: 502, Code: "upstream_error", Message: op + " not set in this test"}
}

func (f *fakeClient) Register(ctx context.Context, r chabi.Register) (chabi.User, error) {
	f.count("Register", ctx, nil)
	if f.register == nil {
		return chabi.User{}, notSet("Register")
	}
	return f.register(r)
}
func (f *fakeClient) Login(ctx context.Context, email, password string, m chabi.ClientMeta) (chabi.Tokens, error) {
	f.count("Login", ctx, &m)
	if f.login == nil {
		return chabi.Tokens{}, notSet("Login")
	}
	return f.login(email, password)
}
func (f *fakeClient) LoginMFA(ctx context.Context, mt, code string, m chabi.ClientMeta) (chabi.Tokens, error) {
	f.count("LoginMFA", ctx, &m)
	if f.loginMFA == nil {
		return chabi.Tokens{}, notSet("LoginMFA")
	}
	return f.loginMFA(mt, code)
}
func (f *fakeClient) Refresh(ctx context.Context, rt string, m chabi.ClientMeta) (chabi.Tokens, error) {
	f.count("Refresh", ctx, &m)
	if f.refresh == nil {
		return chabi.Tokens{}, notSet("Refresh")
	}
	return f.refresh(rt)
}
func (f *fakeClient) Logout(ctx context.Context, rt string, m chabi.ClientMeta) error {
	f.count("Logout", ctx, &m)
	f.mu.Lock()
	f.logoutCtx, f.logoutErr = ctx, ctx.Err()
	f.mu.Unlock()
	if f.logout == nil {
		return nil
	}
	return f.logout(rt)
}
func (f *fakeClient) Introspect(ctx context.Context, tok string) (chabi.Introspection, error) {
	f.count("Introspect", ctx, nil)
	if f.introspect == nil {
		return chabi.Introspection{}, notSet("Introspect")
	}
	return f.introspect(tok)
}
func (f *fakeClient) Me(ctx context.Context, access string) (chabi.Profile, error) {
	f.count("Me", ctx, nil)
	if f.me == nil {
		return chabi.Profile{}, notSet("Me")
	}
	return f.me(access)
}
func (f *fakeClient) Sessions(ctx context.Context, access string) ([]chabi.Session, error) {
	f.count("Sessions", ctx, nil)
	if f.sessions == nil {
		return nil, notSet("Sessions")
	}
	return f.sessions(access)
}
func (f *fakeClient) RevokeSession(ctx context.Context, access, id string) error {
	f.count("RevokeSession", ctx, nil)
	if f.revoke == nil {
		return nil
	}
	return f.revoke(access, id)
}
func (f *fakeClient) MFA(ctx context.Context, access string) (chabi.MFAStatus, error) {
	f.count("MFA", ctx, nil)
	if f.mfa == nil {
		return chabi.MFAStatus{}, notSet("MFA")
	}
	return f.mfa(access)
}
func (f *fakeClient) BeginTOTP(ctx context.Context, access, password string) (chabi.TOTPSetup, error) {
	f.count("BeginTOTP", ctx, nil)
	if f.beginTOTP == nil {
		return chabi.TOTPSetup{}, notSet("BeginTOTP")
	}
	return f.beginTOTP(access, password)
}
func (f *fakeClient) ConfirmTOTP(ctx context.Context, access, code string) ([]string, error) {
	f.count("ConfirmTOTP", ctx, nil)
	if f.confirmTOTP == nil {
		return nil, notSet("ConfirmTOTP")
	}
	return f.confirmTOTP(access, code)
}

// harness is a backend under test with a fake Chabi, a JWKS and a clock.
type harness struct {
	t     *testing.T
	cfg   Config
	clock *clock
	jwks  *jwksServer
	fake  *fakeClient
	app   *app
	h     http.Handler
}

func newHarness(t *testing.T, edit func(*Config)) *harness {
	t.Helper()
	j := newJWKS(t)
	cfg := testConfig(j.URL)
	if edit != nil {
		edit(&cfg)
	}
	ck := newClock()
	fake := newFakeClient()
	a, err := newApp(cfg, fake, newNoteStore(ck.Now), ck.Now)
	if err != nil {
		t.Fatal(err)
	}
	a.log = log.New(io.Discard, "", 0)
	return &harness{t: t, cfg: cfg, clock: ck, jwks: j, fake: fake, app: a, h: a.handler()}
}

// do sends one request. Headers are "Name: value" strings.
func (h *harness) do(method, target, body string, headers ...string) *httptest.ResponseRecorder {
	h.t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, r)
	req.RemoteAddr = "192.0.2.10:5555"
	for _, hv := range headers {
		k, v, _ := strings.Cut(hv, ": ")
		req.Header.Add(k, v)
	}
	w := httptest.NewRecorder()
	h.h.ServeHTTP(w, req)
	return w
}

// post is a same-origin JSON request, as the frontend sends.
func (h *harness) post(method, target, body string, headers ...string) *httptest.ResponseRecorder {
	h.t.Helper()
	return h.do(method, target, body, append([]string{"Origin: " + testOrigin, "Content-Type: application/json"}, headers...)...)
}

// sessionCookie returns a Cookie header for a session sealed by the backend.
func (h *harness) sessionCookie(s sessionData) string {
	h.t.Helper()
	v, err := h.app.cookies.session.Seal(h.app.cookies.name, s)
	if err != nil {
		h.t.Fatal(err)
	}
	return "Cookie: " + h.app.cookies.name + "=" + v
}

type chabiTokens = chabi.Tokens

// tokens is what the fake Chabi answers a sign-in with: a fresh access token
// for Ada, refresh token "rt-1", session "sid-ada".
func (h *harness) tokens() chabi.Tokens {
	return chabi.Tokens{AccessToken: tokenFor(h.t, h.clock.Now(), nil), ExpiresIn: 900, RefreshToken: "rt-1",
		SessionID: "sid-ada"}
}

// freshSession is a session whose access token is valid for 15 minutes.
func (h *harness) freshSession() sessionData {
	now := h.clock.Now()
	return sessionData{AccessToken: tokenFor(h.t, now, nil), RefreshToken: "rt-1",
		ExpiresAt: now.Add(15 * time.Minute).Unix(), SessionID: "sid-ada"}
}

func errorCode(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct {
		Error struct {
			Code    string            `json:"code"`
			Message string            `json:"message"`
			Details map[string]string `json:"details"`
		} `json:"error"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("error body %q: %v", w.Body.String(), err)
	}
	return body.Error.Code
}

// setCookies returns the Set-Cookie lines by cookie name.
func setCookies(w *httptest.ResponseRecorder) map[string]*http.Cookie {
	out := map[string]*http.Cookie{}
	for _, c := range (&http.Response{Header: w.Header()}).Cookies() {
		out[c.Name] = c
	}
	return out
}

// TestClaims is the claim set tests edit before signing.
type TestClaims = jwt.Claims

// setCookieLines returns the Set-Cookie lines for one cookie name.
func setCookieLines(w *httptest.ResponseRecorder, name string) []string {
	var out []string
	for _, l := range w.Header().Values("Set-Cookie") {
		if strings.HasPrefix(l, name+"=") {
			out = append(out, l)
		}
	}
	return out
}
