package main

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"example.com/chabi-fullstack-angular-go/chabi"
)

// Contract alignment of 2026-12-21: the rulings on JWKS outages, tokens
// without exp, the backend's own 500, repeated Origin headers, bad Chabi
// answers at sign-in and refresh, and path spellings.

func TestKeysNeverFetchedAnswers503AndKeepsTheCookie(t *testing.T) {
	h := newHarness(t, nil)
	h.jwks.down.Store(true)
	h.fake.me = nil
	w := h.do("GET", "/bff/me", "", h.sessionCookie(h.freshSession()))
	if w.Code != 503 || errorCode(t, w) != "chabi_unavailable" {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if len(w.Header().Values("Set-Cookie")) != 0 {
		t.Errorf("the cookie was touched: %v", w.Header().Values("Set-Cookie"))
	}
	w = h.do("GET", "/api/me", "", bearer(h.tokens().AccessToken))
	if w.Code != 503 || errorCode(t, w) != "chabi_unavailable" {
		t.Errorf("/api/me: %d %s", w.Code, w.Body)
	}
	// Chabi comes back: the same cookie works.
	h.jwks.down.Store(false)
	h.clock.Add(31 * time.Second)
	h.fake.me = func(string) (chabi.Profile, error) { return chabi.Profile{Sub: "user-ada"}, nil }
	if w := h.do("GET", "/bff/me", "", h.sessionCookie(h.freshSession())); w.Code != 200 {
		t.Errorf("after the outage: %d %s", w.Code, w.Body)
	}
}

func TestKeysFetchedEarlierStayUsableDuringAnOutage(t *testing.T) {
	h := newHarness(t, nil)
	if w := h.do("GET", "/api/me", "", bearer(h.tokens().AccessToken)); w.Code != 200 {
		t.Fatalf("first fetch: %d %s", w.Code, w.Body)
	}
	h.jwks.down.Store(true)
	h.clock.Add(10 * time.Minute) // past keysTTL and minRefetch
	if w := h.do("GET", "/api/me", "", bearer(tokenFor(t, h.clock.Now(), nil))); w.Code != 200 {
		t.Fatalf("during the outage: %d %s", w.Code, w.Body)
	}
	// A bad signature under a cached key is still a verdict, not an outage.
	tok := tokenFor(t, h.clock.Now(), nil)
	parts := strings.Split(tok, ".")
	h.clock.Add(31 * time.Second)
	if w := h.do("GET", "/api/me", "", bearer(parts[0]+"."+parts[1]+"."+flip(parts[2]))); w.Code != 401 {
		t.Errorf("tampered token during the outage: %d %s", w.Code, w.Body)
	}
}

func TestTokenWithoutExpIsInvalidNotExpired(t *testing.T) {
	h := newHarness(t, nil)
	tok := tokenFor(t, h.clock.Now(), func(c *TestClaims) { c.ExpiresAt = 0 })
	w := h.do("GET", "/api/me", "", bearer(tok))
	if w.Code != 401 || errorCode(t, w) != "invalid_token" {
		t.Fatalf("/api/me: %d %s", w.Code, w.Body)
	}
	s := h.freshSession()
	s.AccessToken = tok
	w = h.do("GET", "/bff/me", "", h.sessionCookie(s))
	if w.Code != 401 || errorCode(t, w) != "invalid_token" {
		t.Fatalf("/bff/me: %d %s", w.Code, w.Body)
	}
	// An exp in the past stays token_expired.
	old := tokenFor(t, h.clock.Now(), func(c *TestClaims) { c.ExpiresAt = h.clock.Now().Add(-time.Hour).Unix() })
	if w := h.do("GET", "/api/me", "", bearer(old)); errorCode(t, w) != "token_expired" {
		t.Errorf("past exp: %d %s", w.Code, w.Body)
	}
}

func TestPanicAnswersInternalErrorWithoutSecrets(t *testing.T) {
	var buf bytes.Buffer
	h := newHarness(t, nil)
	h.app.log = log.New(&buf, "", 0)
	h.h = h.app.handler()
	h.fake.login = func(e, p string) (chabi.Tokens, error) { panic("boom-secret-token-" + p) }
	w := h.post("POST", "/bff/signin", `{"email":"ada@example.com","password":"hunter2-password"}`, "Authorization: Bearer bearer-secret")
	if w.Code != 500 || errorCode(t, w) != "internal_error" {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type %q", ct)
	}
	if w.Header().Get("X-Content-Type-Options") == "" {
		t.Error("security headers missing on the 500")
	}
	out := w.Body.String() + buf.String()
	if buf.Len() == 0 {
		t.Error("the panic was not logged")
	}
	for _, secret := range []string{"boom-secret", "hunter2-password", "bearer-secret", testSecret, "app-secret"} {
		if strings.Contains(out, secret) {
			t.Errorf("body or log holds %q:\n%s", secret, out)
		}
	}
}

func TestMoreThanOneOriginHeaderIsRefused(t *testing.T) {
	h := newHarness(t, nil)
	h.fake.login = func(e, p string) (chabi.Tokens, error) { return h.tokens(), nil }
	for name, hs := range map[string][]string{
		"the same Origin twice": {"Origin: " + testOrigin, "Origin: " + testOrigin},
		"good then bad":         {"Origin: " + testOrigin, "Origin: http://evil.example"},
		"bad then good":         {"Origin: http://evil.example", "Origin: " + testOrigin},
	} {
		w := h.do("POST", "/bff/signin", `{"email":"a@b.c","password":"pw"}`, append(hs, "Content-Type: application/json")...)
		if w.Code != 403 || errorCode(t, w) != "forbidden_origin" {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	if n := h.fake.n("Login"); n != 0 {
		t.Errorf("Login reached %d times", n)
	}
}

func TestMFARequiredWithANonPositiveLifetimeIsUpstreamError(t *testing.T) {
	for _, exp := range []string{"0", "-1", "-300", "soon", "", "1.5"} {
		h := newHarness(t, nil)
		h.fake.login = func(e, p string) (chabi.Tokens, error) {
			return chabi.Tokens{}, chabi.FromChabi("mfa_required", "two-step", map[string]string{"mfa_token": "mt", "expires_in": exp})
		}
		w := h.post("POST", "/bff/signin", `{"email":"ada@example.com","password":"pw"}`)
		if w.Code != 502 || errorCode(t, w) != "upstream_error" {
			t.Errorf("expires_in %s: %d %s", exp, w.Code, w.Body)
		}
		if len(w.Header().Values("Set-Cookie")) != 0 {
			t.Errorf("expires_in %s: cookies set %v", exp, w.Header().Values("Set-Cookie"))
		}
	}
}

func TestEmptySessionIDFromChabiIsUpstreamError(t *testing.T) {
	t.Run("sign-in", func(t *testing.T) {
		h := newHarness(t, nil)
		h.fake.login = func(e, p string) (chabi.Tokens, error) {
			tk := h.tokens()
			tk.SessionID = ""
			return tk, nil
		}
		w := h.post("POST", "/bff/signin", `{"email":"ada@example.com","password":"pw"}`)
		if w.Code != 502 || errorCode(t, w) != "upstream_error" || len(w.Header().Values("Set-Cookie")) != 0 {
			t.Fatalf("%d %s %v", w.Code, w.Body, w.Header().Values("Set-Cookie"))
		}
	})
	// CONTRACT.md section 4.2: an unusable refresh answer is an upstream_error
	// with no cookie; while the access token has not expired the request goes
	// on with it, and the answer is not remembered.
	refresh := func(t *testing.T, left time.Duration) (*harness, *httptest.ResponseRecorder) {
		h := newHarness(t, nil)
		h.fake.refresh = func(string) (chabi.Tokens, error) {
			tk := h.tokens()
			tk.SessionID = ""
			return tk, nil
		}
		h.fake.me = func(string) (chabi.Profile, error) { return chabi.Profile{Sub: "user-ada"}, nil }
		s := h.freshSession()
		s.ExpiresAt = h.clock.Now().Add(left).Unix()
		return h, h.do("GET", "/bff/me", "", h.sessionCookie(s))
	}
	t.Run("refresh with a valid token", func(t *testing.T) {
		h, w := refresh(t, 10*time.Second) // inside the leeway, not expired
		if w.Code != 200 || len(w.Header().Values("Set-Cookie")) != 0 {
			t.Fatalf("%d %s %v", w.Code, w.Body, w.Header().Values("Set-Cookie"))
		}
		if n := h.app.refresh.size(); n != 0 {
			t.Errorf("the unusable answer is remembered (%d entries)", n)
		}
	})
	t.Run("refresh with an expired token", func(t *testing.T) {
		h, w := refresh(t, -time.Second)
		if w.Code != 502 || errorCode(t, w) != "upstream_error" || len(w.Header().Values("Set-Cookie")) != 0 {
			t.Fatalf("%d %s %v", w.Code, w.Body, w.Header().Values("Set-Cookie"))
		}
		if n := h.app.refresh.size(); n != 0 {
			t.Errorf("the unusable answer is remembered (%d entries)", n)
		}
	})
}

// Pinning tests: the audit found Go not vulnerable; these keep it so.
func TestPathSpellingsWithABadOriginNeverReachSignIn(t *testing.T) {
	h := newHarness(t, nil)
	h.fake.login = func(e, p string) (chabi.Tokens, error) { return h.tokens(), nil }
	for _, path := range []string{"/%62ff/signin", "/bff/signin;x", "//bff/signin", "/bff/./signin"} {
		for _, origin := range []string{"Origin: http://evil.example", "Origin: null"} {
			w := h.do("POST", path, `{"email":"a@b.c","password":"pw"}`, origin, "Content-Type: application/json")
			if !refusedStatus(w.Code) {
				t.Errorf("%s with %s: %d %s", path, origin, w.Code, w.Body)
			}
			if len(setCookies(w)) != 0 {
				t.Errorf("%s with %s: cookies set", path, origin)
			}
		}
	}
	if n := h.fake.n("Login"); n != 0 {
		t.Errorf("Login reached %d times", n)
	}
}

// refusedStatus is what a path spelling may get: 403, 404 or 405.
func refusedStatus(code int) bool { return code == 403 || code == 404 || code == 405 }

func TestPathSpellingsWithAValidOriginNeverReachSignIn(t *testing.T) {
	h := newHarness(t, nil)
	h.fake.login = func(e, p string) (chabi.Tokens, error) { return h.tokens(), nil }
	h.fake.me = func(string) (chabi.Profile, error) { return chabi.Profile{Sub: "user-ada"}, nil }
	for _, path := range []string{"/%62ff/signin", "/bff/signin;x", "//bff/signin", "/bff/./signin", "/BFF/signin"} {
		w := h.post("POST", path, `{"email":"a@b.c","password":"pw"}`)
		if !refusedStatus(w.Code) {
			t.Errorf("POST %s: %d %s", path, w.Code, w.Body)
		}
		if len(w.Header().Values("Set-Cookie")) != 0 {
			t.Errorf("POST %s: cookies set", path)
		}
	}
	if n := h.fake.n("Login"); n != 0 {
		t.Errorf("Login reached %d times", n)
	}
	for _, path := range []string{"/BFF/me", "/%62ff/me"} {
		w := h.do("GET", path, "", h.sessionCookie(h.freshSession()))
		if !refusedStatus(w.Code) {
			t.Errorf("GET %s: %d %s", path, w.Code, w.Body)
		}
	}
}

func TestAPIBoundPathsMustBeCanonical(t *testing.T) {
	h := newHarness(t, nil)
	h.fake.login = func(e, p string) (chabi.Tokens, error) { return h.tokens(), nil }
	for _, c := range []struct{ method, path string }{
		{"GET", "/api;x/me"}, {"GET", "/API;x/me"}, {"POST", "/bff;a=b/signin"}, {"GET", "/bff;a=b/me"},
	} {
		var w = h.do(c.method, c.path, "", "Authorization: Bearer "+h.tokens().AccessToken, h.sessionCookie(h.freshSession()))
		if c.method == "POST" {
			w = h.post(c.method, c.path, `{"email":"a@b.c","password":"pw"}`)
		}
		if w.Code != 404 || errorCode(t, w) != "not_found" {
			t.Errorf("%s %s: %d %s", c.method, c.path, w.Code, w.Body)
		}
		if len(w.Header().Values("Set-Cookie")) != 0 {
			t.Errorf("%s %s: cookies set", c.method, c.path)
		}
	}
	if n := h.fake.n("Login"); n != 0 {
		t.Errorf("Login reached %d times", n)
	}
}

func TestCanonicalPathsStillWork(t *testing.T) {
	h := newHarness(t, nil)
	w := h.post("POST", "/bff/notes", `{"text":"hi"}`, h.sessionCookie(h.freshSession()))
	if w.Code != 201 {
		t.Fatalf("POST /bff/notes: %d %s", w.Code, w.Body)
	}
	var n struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &n); err != nil || n.ID == "" {
		t.Fatalf("note %s: %v", w.Body, err)
	}
	if w := h.do("GET", "/api/notes", "", bearer(h.tokens().AccessToken)); w.Code != 200 {
		t.Errorf("GET /api/notes: %d %s", w.Code, w.Body)
	}
	if w := h.post("DELETE", "/bff/notes/"+n.ID, "", h.sessionCookie(h.freshSession())); w.Code != 204 {
		t.Errorf("DELETE /bff/notes/{id}: %d %s", w.Code, w.Body)
	}
}

// The GraphQL documents the backend sends are the ones in CONTRACT.md
// section 10, word for word, and every document there is one the backend has.
func TestGraphQLDocumentsAreTheContracts(t *testing.T) {
	contract, err := os.ReadFile("../../CONTRACT.md")
	if err != nil {
		t.Fatal(err)
	}
	var inContract []string
	for _, block := range strings.Split(string(contract), "```graphql\n")[1:] {
		doc, _, _ := strings.Cut(block, "```")
		inContract = append(inContract, strings.TrimSpace(doc))
	}
	files, err := filepath.Glob("chabi/graphql/*.graphql")
	if err != nil || len(files) == 0 {
		t.Fatalf("no documents: %v", err)
	}
	ours := map[string]bool{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		ours[strings.TrimSpace(string(b))] = true
	}
	for _, d := range inContract {
		if !ours[d] {
			t.Errorf("CONTRACT.md has a document the backend does not send:\n%s", d)
		}
		delete(ours, d)
	}
	for d := range ours {
		t.Errorf("the backend sends a document CONTRACT.md does not have:\n%s", d)
	}
}
