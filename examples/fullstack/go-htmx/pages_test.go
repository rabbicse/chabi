package main

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"example.com/chabi-fullstack-go-htmx/chabi"
)

// form is a same-origin form post, as a browser sends it with JavaScript off.
func (h *harness) form(target string, v url.Values, headers ...string) *httptest.ResponseRecorder {
	h.t.Helper()
	return h.do("POST", target, v.Encode(),
		append([]string{"Origin: " + testOrigin, "Content-Type: application/x-www-form-urlencoded"}, headers...)...)
}

// signedIn makes the fake Chabi know p and returns a Cookie header for a
// session whose access token carries p's roles and permissions.
func (h *harness) signedIn(p person) string {
	h.t.Helper()
	h.fake.me = func(string) (chabi.Profile, error) {
		return chabi.Profile{Sub: p.sub, Email: p.email, Name: "Ada L", Roles: p.roles, Permissions: p.perms}, nil
	}
	now := h.clock.Now()
	return h.sessionCookie(sessionData{
		AccessToken: tokenFor(h.t, now, func(c *TestClaims) {
			c.Subject, c.Email, c.Roles, c.Permissions = p.sub, p.email, p.roles, p.perms
		}),
		RefreshToken: "rt-1", ExpiresAt: now.Add(15 * time.Minute).Unix(), SessionID: "sid-ada"})
}

func location(w *httptest.ResponseRecorder) string { return w.Header().Get("Location") }

// pagePosts is every state-changing page route, with a body that would work
// for a signed-in user.
var pagePosts = []struct {
	path string
	body url.Values
}{
	{"/signin", url.Values{"email": {"ada@example.com"}, "password": {"pw"}}},
	{"/signin/mfa", url.Values{"code": {"123456"}}},
	{"/signup", url.Values{"name": {"Ada"}, "email": {"ada@example.com"}, "password": {"a long password"}}},
	{"/signout", nil},
	{"/notes", url.Values{"text": {"hello"}}},
	{"/notes/abc123/delete", nil},
	{"/sessions/sid-other/delete", nil},
	{"/security/totp", url.Values{"password": {"pw"}}},
	{"/security/totp/confirm", url.Values{"code": {"123456"}}},
}

// Every page route that changes something checks the Origin and the form
// content type before it opens a cookie or calls Chabi (CONTRACT.md 4.1).
func TestPagePostsRefuseForeignOriginsAndOtherContentTypes(t *testing.T) {
	h := newHarness(t, nil)
	cookie := h.signedIn(writer)
	form := "application/x-www-form-urlencoded"
	for _, route := range pagePosts {
		for name, hs := range map[string][]string{
			"no Origin":        {"Content-Type: " + form},
			"foreign Origin":   {"Origin: http://evil.example", "Content-Type: " + form},
			"Origin null":      {"Origin: null", "Content-Type: " + form},
			"trailing slash":   {"Origin: " + testOrigin + "/", "Content-Type: " + form},
			"look-alike":       {"Origin: " + testOrigin + ".evil.example", "Content-Type: " + form},
			"two Origins":      {"Origin: " + testOrigin, "Origin: " + testOrigin, "Content-Type: " + form},
			"JSON body":        {"Origin: " + testOrigin, "Content-Type: application/json"},
			"multipart":        {"Origin: " + testOrigin, "Content-Type: multipart/form-data; boundary=x"},
			"text/plain":       {"Origin: " + testOrigin, "Content-Type: text/plain"},
			"no content type":  {"Origin: " + testOrigin},
			"foreign + cookie": {"Origin: http://evil.example", "Content-Type: " + form, cookie},
		} {
			w := h.do("POST", route.path, route.body.Encode(), hs...)
			if w.Code != 403 {
				t.Errorf("POST %s with %s: %d, want 403", route.path, name, w.Code)
			}
			if len(w.Header().Values("Set-Cookie")) != 0 || w.Header().Get("Location") != "" {
				t.Errorf("POST %s with %s: cookie or redirect on a refused request", route.path, name)
			}
		}
	}
	if n := len(h.fake.calls); n != 0 {
		t.Errorf("Chabi was called %d times by refused requests: %v", n, h.fake.calls)
	}
	// The same requests with the right headers are not refused.
	for _, route := range pagePosts {
		if w := h.form(route.path, route.body, cookie); w.Code == 403 {
			t.Errorf("POST %s with a good Origin: 403", route.path)
		}
	}
}

// Other spellings of a page route are never the route (CONTRACT.md 4.1, 5.17).
func TestPageRoutePathSpellingsAreNotRoutes(t *testing.T) {
	h := newHarness(t, nil)
	h.fake.login = func(e, p string) (chabiTokens, error) { return h.tokens(), nil }
	for _, path := range []string{"/signin/", "/%73ignin", "/SignIn", "/signin;x", "//signin", "/./signin", "/signin/.",
		"/%2esignin", "/x/../signin", "/signout/", "/notes/", "/Notes"} {
		w := h.form(path, url.Values{"email": {"a@example.com"}, "password": {"pw"}})
		if w.Code != 404 && w.Code != 403 && w.Code != 405 {
			t.Errorf("POST %s: %d, want 403, 404 or 405", path, w.Code)
		}
		if len(w.Header().Values("Set-Cookie")) != 0 || w.Header().Get("Location") != "" {
			t.Errorf("POST %s: cookie or redirect", path)
		}
	}
	if h.fake.n("Login") != 0 {
		t.Error("a spelling reached sign-in")
	}
	for _, path := range []string{"/dashboard/", "/Dashboard", "/%64ashboard", "/signin/."} {
		if w := h.do("GET", path, ""); w.Code != 404 {
			t.Errorf("GET %s: %d, want 404", path, w.Code)
		}
	}
}

// Pages are plain HTML: no JavaScript, no HX-Request header needed.
func TestPagesWorkWithJavaScriptOff(t *testing.T) {
	h := newHarness(t, nil)
	h.fake.login = func(e, p string) (chabiTokens, error) { return h.tokens(), nil }
	h.fake.me = func(string) (chabi.Profile, error) {
		return chabi.Profile{Sub: "user-ada", Email: "ada@example.com", Roles: writer.roles, Permissions: writer.perms}, nil
	}

	w := h.do("GET", "/", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "<h1>Chabi notes</h1>") ||
		!strings.Contains(w.Body.String(), `href="/signin"`) || !strings.Contains(w.Body.String(), `href="/signup"`) {
		t.Fatalf("GET /: %d %s", w.Code, w.Body)
	}
	if !strings.Contains(w.Body.String(), `data-testid="transport">REST<`) {
		t.Errorf("no transport badge: %s", w.Body)
	}
	w = h.do("GET", "/signin", "")
	body := w.Body.String()
	for _, want := range []string{"<h1>Sign in</h1>", `method="post"`, `action="/signin"`, `name="email"`, `name="password"`, ">Sign in</button>"} {
		if w.Code != 200 || !strings.Contains(body, want) {
			t.Fatalf("GET /signin lacks %q: %d %s", want, w.Code, body)
		}
	}

	// The form post is a 303 to a page path, with the cookie, whatever the headers.
	w = h.form("/signin", url.Values{"email": {"ada@example.com"}, "password": {"pw"}})
	if w.Code != 303 || location(w) != "/dashboard" || setCookies(w)[h.app.cookies.name] == nil {
		t.Fatalf("POST /signin: %d %q %v", w.Code, location(w), w.Header())
	}
	cookie := "Cookie: " + h.app.cookies.name + "=" + setCookies(w)[h.app.cookies.name].Value
	plain := h.do("GET", "/dashboard", "", cookie)
	htmx := h.do("GET", "/dashboard", "", cookie, "HX-Request: true", "HX-Boosted: true")
	if plain.Code != 200 || !strings.Contains(plain.Body.String(), "<h1>Notes</h1>") {
		t.Fatalf("GET /dashboard: %d %s", plain.Code, plain.Body)
	}
	if plain.Body.String() != htmx.Body.String() {
		t.Error("the page differs with an HX-Request header: the server must not depend on htmx")
	}
}

func TestSignedOutAndSignedInRedirects(t *testing.T) {
	h := newHarness(t, nil)
	for _, p := range []string{"/dashboard", "/sessions", "/security", "/reports"} {
		w := h.do("GET", p, "")
		if w.Code != 303 || location(w) != "/signin" {
			t.Errorf("signed-out GET %s: %d %q", p, w.Code, location(w))
		}
	}
	cookie := h.signedIn(writer)
	for _, p := range []string{"/signin", "/signup", "/signin/mfa"} {
		w := h.do("GET", p, "", cookie)
		if w.Code != 303 || location(w) != "/dashboard" {
			t.Errorf("signed-in GET %s: %d %q", p, w.Code, location(w))
		}
	}
	w := h.do("GET", "/", "", cookie)
	if !strings.Contains(w.Body.String(), `href="/dashboard"`) || strings.Contains(w.Body.String(), `href="/signup"`) {
		t.Errorf("signed-in home: %s", w.Body)
	}
}

// Note text, and every other server value, is escaped by html/template.
func TestNoteTextIsEscaped(t *testing.T) {
	h := newHarness(t, nil)
	cookie := h.signedIn(writer)
	attacks := []string{`<script>alert(1)</script>`, `"><img src=x onerror=alert(1)>`, `<b onmouseover=x>hi</b>`, `' onfocus='x`}
	for _, text := range attacks {
		h.addNote(writer, text)
	}
	h.fake.me = func(string) (chabi.Profile, error) {
		return chabi.Profile{Sub: "user-ada", Email: `ada"><script>1</script>@example.com`, Name: `<i>Ada</i>`,
			Roles: []string{"<u>r</u>"}, Permissions: writer.perms}, nil
	}
	w := h.do("GET", "/dashboard", "", cookie)
	body := w.Body.String()
	for _, bad := range []string{"<script>alert", "<img src=x", "<b onmouseover", "<script>1", "<i>Ada", "<u>r"} {
		if strings.Contains(body, bad) {
			t.Errorf("unescaped %q in the dashboard", bad)
		}
	}
	for _, good := range []string{"&lt;script&gt;alert(1)&lt;/script&gt;", "&lt;img src=x onerror=alert(1)&gt;", "&lt;b onmouseover=x&gt;hi&lt;/b&gt;"} {
		if !strings.Contains(body, good) {
			t.Errorf("escaped text %q missing", good)
		}
	}
	// Nothing in the markup runs: no inline script, no event handler or style attribute.
	if m := regexp.MustCompile(`(?i)<script(\s[^>]*)?>`).FindAllString(body, -1); len(m) != 1 || !strings.Contains(m[0], `src="/static/htmx.min.js"`) {
		t.Errorf("scripts in the page: %v", m)
	}
	for _, tag := range regexp.MustCompile(`<[a-zA-Z][^>]*>`).FindAllString(body, -1) {
		if regexp.MustCompile(`(?i)\s(on[a-z]+|style)=`).MatchString(tag) {
			t.Errorf("an event handler or style attribute in the markup: %s", tag)
		}
	}
}

// Messages in the URL pick a fixed text: they are never echoed.
func TestFlashMessagesAreFixedTexts(t *testing.T) {
	h := newHarness(t, nil)
	w := h.do("GET", "/signin?error=%3Cscript%3Ealert(1)%3C/script%3E&notice=%3Cb%3Ex%3C/b%3E", "")
	body := w.Body.String()
	if strings.Contains(body, "script>alert") || strings.Contains(body, "<b>x") || strings.Contains(body, "&lt;b") {
		t.Errorf("a query value reached the page: %s", body)
	}
	if !strings.Contains(body, "Something went wrong. Try again.") {
		t.Errorf("unknown error key: %s", body)
	}
	for q, text := range map[string]string{
		"error=invalid_credentials":      "Wrong email or password.",
		"error=validation_password":      "Choose a longer, less common password.",
		"error=rate_limited":             "Too many requests. Wait a moment and try again.",
		"notice=signed_out":              "You are signed out.",
		"notice=session_ended":           "Your session ended. Sign in again.",
		"notice=check_email":             "Check your email to finish creating your account.",
		"error=chabi_unavailable":        "The sign-in service is unavailable. Try again later.",
		"error=forbidden_origin":         "This request was refused.",
		"error=invalid_mfa_code":         "That code did not work. Try another one.",
		"error=validation_failed":        "Check the form and try again.",
		"error=validation_text":          "A note is 1 to 500 characters.",
		"error=email_taken":              "An account with this email already exists.",
		"error=mfa_not_started&notice=x": "The setup expired. Start again.",
	} {
		if w := h.do("GET", "/signin?"+q, ""); !strings.Contains(w.Body.String(), text) {
			t.Errorf("?%s: %q missing", q, text)
		}
	}
}

func TestSignInErrorsAndMFA(t *testing.T) {
	h := newHarness(t, nil)
	h.fake.login = func(e, p string) (chabiTokens, error) {
		switch e {
		case "mfa@example.com":
			return chabiTokens{}, chabi.FromChabi("mfa_required", "x", map[string]string{"mfa_token": "mfa-secret", "expires_in": "300"})
		case "ok@example.com":
			return h.tokens(), nil
		}
		return chabiTokens{}, chabi.FromChabi("invalid_credentials", "x", nil)
	}
	w := h.form("/signin", url.Values{"email": {"bad@example.com"}, "password": {"x"}})
	if w.Code != 303 || location(w) != "/signin?error=invalid_credentials" || len(w.Header().Values("Set-Cookie")) != 0 {
		t.Errorf("bad credentials: %d %q %v", w.Code, location(w), w.Header())
	}
	w = h.form("/signin", url.Values{"email": {"mfa@example.com"}, "password": {"x"}})
	mfaCookie := setCookies(w)[h.app.cookies.mfaName]
	if w.Code != 303 || location(w) != "/signin/mfa" || mfaCookie == nil || setCookies(w)[h.app.cookies.name] != nil {
		t.Fatalf("mfa_required: %d %q %v", w.Code, location(w), w.Header())
	}
	if strings.Contains(w.Header().Get("Location"), "mfa-secret") || strings.Contains(w.Body.String(), "mfa-secret") {
		t.Error("the MFA token reached the browser")
	}
	mfaHeader := "Cookie: " + h.app.cookies.mfaName + "=" + mfaCookie.Value
	h.fake.loginMFA = func(tok, code string) (chabiTokens, error) {
		if code != "123456" {
			return chabiTokens{}, chabi.FromChabi("invalid_mfa_code", "x", nil)
		}
		return h.tokens(), nil
	}
	w = h.form("/signin/mfa", url.Values{"code": {"000000"}}, mfaHeader)
	if w.Code != 303 || location(w) != "/signin/mfa?error=invalid_mfa_code" {
		t.Errorf("wrong code: %d %q", w.Code, location(w))
	}
	w = h.form("/signin/mfa", url.Values{"code": {"123456"}}, mfaHeader)
	if w.Code != 303 || location(w) != "/dashboard" || setCookies(w)[h.app.cookies.name] == nil {
		t.Errorf("right code: %d %q %v", w.Code, location(w), w.Header())
	}
	// Without an MFA cookie (expired, or the page opened directly) the user goes
	// back to the page with the password form, not round to the code form.
	w = h.form("/signin/mfa", url.Values{"code": {"123456"}})
	if w.Code != 303 || location(w) != "/signin?error=invalid_mfa_token" {
		t.Errorf("no MFA cookie: %d %q", w.Code, location(w))
	}
}

func TestPageSignUp(t *testing.T) {
	h := newHarness(t, nil)
	h.fake.register = func(r chabi.Register) (chabi.User, error) { return chabi.User{}, nil }
	h.fake.login = func(e, p string) (chabiTokens, error) { return h.tokens(), nil }
	w := h.form("/signup", url.Values{"name": {"Ada"}, "email": {"ada@example.com"}, "password": {"a long password"}})
	if w.Code != 303 || location(w) != "/dashboard" || setCookies(w)[h.app.cookies.name] == nil {
		t.Errorf("sign-up: %d %q", w.Code, location(w))
	}
	h.fake.login = func(e, p string) (chabiTokens, error) {
		return chabiTokens{}, chabi.FromChabi("email_not_verified", "x", nil)
	}
	w = h.form("/signup", url.Values{"email": {"ada@example.com"}, "password": {"a long password"}})
	if w.Code != 303 || location(w) != "/signin?notice=check_email" {
		t.Errorf("sign-up needing e-mail: %d %q", w.Code, location(w))
	}
	h.fake.register = func(r chabi.Register) (chabi.User, error) {
		return chabi.User{}, chabi.FromChabi("validation_failed", "x", map[string]string{"password": "too short"})
	}
	w = h.form("/signup", url.Values{"email": {"ada@example.com"}, "password": {"x"}})
	if w.Code != 303 || location(w) != "/signup?error=validation_password" {
		t.Errorf("weak password: %d %q", w.Code, location(w))
	}
}

func TestNotesThroughForms(t *testing.T) {
	h := newHarness(t, nil)
	cookie := h.signedIn(writer)
	// Browsers send a textarea's line breaks as CRLF.
	w := h.form("/notes", url.Values{"text": {"line one\r\nline two"}}, cookie)
	if w.Code != 303 || location(w) != "/dashboard" {
		t.Fatalf("add: %d %q %s", w.Code, location(w), w.Body)
	}
	notes := h.app.notes.list()
	if len(notes) != 1 || notes[0].Text != "line one\nline two" {
		t.Fatalf("stored %+v", notes)
	}
	page := h.do("GET", "/dashboard", "", cookie).Body.String()
	if !strings.Contains(page, "line one\nline two") || !strings.Contains(page, ">Delete</button>") ||
		!strings.Contains(page, `action="/notes/`+notes[0].ID+`/delete"`) || !strings.Contains(page, `aria-label="Notes"`) {
		t.Errorf("dashboard: %s", page)
	}
	if w := h.form("/notes", url.Values{"text": {"   "}}, cookie); location(w) != "/dashboard?error=validation_text" {
		t.Errorf("blank note: %d %q", w.Code, location(w))
	}
	// Another writer's note cannot be deleted; the author's can.
	other := h.addNote(writ2, "bob's")
	if w := h.form("/notes/"+other.ID+"/delete", nil, cookie); location(w) != "/dashboard?error=forbidden" {
		t.Errorf("delete another's note: %d %q", w.Code, location(w))
	}
	if w := h.form("/notes/"+notes[0].ID+"/delete", nil, cookie); w.Code != 303 || location(w) != "/dashboard" {
		t.Errorf("delete: %d %q", w.Code, location(w))
	}
	if len(h.app.notes.list()) != 1 {
		t.Error("the note was not deleted")
	}
	if w := h.form("/notes/..%2f..%2fx/delete", nil, cookie); w.Code != 404 {
		t.Errorf("odd id: %d", w.Code)
	}
	if w := h.form("/notes/bad.id/delete", nil, cookie); w.Code != 404 {
		t.Errorf("odd id: %d", w.Code)
	}
}

func TestDashboardForAReaderAndForNoRole(t *testing.T) {
	h := newHarness(t, nil)
	h.addNote(writer, "visible")
	page := h.do("GET", "/dashboard", "", h.signedIn(reader)).Body.String()
	if !strings.Contains(page, "visible") || strings.Contains(page, `for="note-text"`) || strings.Contains(page, ">Add note<") {
		t.Errorf("reader dashboard: %s", page)
	}
	page = h.do("GET", "/dashboard", "", h.signedIn(nobody)).Body.String()
	if !strings.Contains(page, "No role yet: you cannot read notes.") || strings.Contains(page, "visible") {
		t.Errorf("no-role dashboard: %s", page)
	}
	if w := h.form("/notes", url.Values{"text": {"x"}}, h.signedIn(reader)); location(w) != "/dashboard?error=forbidden" {
		t.Errorf("reader posting: %d %q", w.Code, location(w))
	}
}

func TestReportsPage(t *testing.T) {
	h := newHarness(t, nil)
	h.addNote(writer, "a")
	h.addNote(writer, "b")
	h.addNote(writ2, "c")
	page := h.do("GET", "/reports", "", h.signedIn(editor)).Body.String()
	if !strings.Contains(page, "Notes: 3") || !strings.Contains(page, "ada@example.com: 2") || !strings.Contains(page, "bob@example.com: 1") {
		t.Errorf("editor reports: %s", page)
	}
	page = h.do("GET", "/reports", "", h.signedIn(writer)).Body.String()
	if !strings.Contains(page, "Only editors can see reports.") || strings.Contains(page, "Notes: ") {
		t.Errorf("writer reports: %s", page)
	}
}

func TestSessionsPage(t *testing.T) {
	h := newHarness(t, nil)
	cookie := h.signedIn(writer)
	h.fake.sessions = func(string) ([]chabi.Session, error) {
		return []chabi.Session{{ID: "sid-ada", IP: "192.0.2.1", UserAgent: "Firefox", CreatedAt: h.clock.Now()},
			{ID: "sid-other", IP: "192.0.2.2", UserAgent: "<b>Safari</b>", CreatedAt: h.clock.Now()}}, nil
	}
	page := h.do("GET", "/sessions", "", cookie).Body.String()
	if strings.Count(page, "This browser") != 1 || strings.Count(page, ">End session</button>") != 1 ||
		!strings.Contains(page, `action="/sessions/sid-other/delete"`) || strings.Contains(page, "<b>Safari") {
		t.Errorf("sessions: %s", page)
	}
	var revoked string
	h.fake.revoke = func(access, id string) error { revoked = id; return nil }
	w := h.form("/sessions/sid-other/delete", nil, cookie)
	if w.Code != 303 || location(w) != "/sessions?notice=session_ended_other" || revoked != "sid-other" {
		t.Errorf("end session: %d %q %q", w.Code, location(w), revoked)
	}
	// Ending this browser's own session is signing out: the cookie goes with it.
	w = h.form("/sessions/sid-ada/delete", nil, cookie)
	if c := setCookies(w)[h.app.cookies.name]; w.Code != 303 || location(w) != "/signin?notice=signed_out" || c == nil || c.MaxAge >= 0 {
		t.Errorf("end own session: %d %q %v", w.Code, location(w), w.Header())
	}
	if page := h.do("GET", "/sessions?notice=session_ended_other", "", cookie).Body.String(); !strings.Contains(page, "Session ended.") {
		t.Errorf("notice: %s", page)
	}
}

func TestSecurityPageTurnsOnTwoStepSignIn(t *testing.T) {
	h := newHarness(t, nil)
	cookie := h.signedIn(writer)
	enabled := false
	h.fake.mfa = func(string) (chabi.MFAStatus, error) {
		return chabi.MFAStatus{Enabled: enabled, RecoveryCodesLeft: 10}, nil
	}
	page := h.do("GET", "/security", "", cookie).Body.String()
	if !strings.Contains(page, "Two-step sign-in is off") || !strings.Contains(page, `action="/security/totp"`) ||
		!strings.Contains(page, `type="password"`) || strings.Contains(page, "Authenticator secret") {
		t.Errorf("off: %s", page)
	}
	h.fake.beginTOTP = func(access, password string) (chabi.TOTPSetup, error) {
		return chabi.TOTPSetup{Secret: "JBSWY3DPEHPK3PXP", OTPAuthURI: "otpauth://x"}, nil
	}
	w := h.form("/security/totp", url.Values{"password": {"pw"}}, cookie)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "JBSWY3DPEHPK3PXP") || !strings.Contains(w.Body.String(), `aria-label="Authenticator secret"`) ||
		!strings.Contains(w.Body.String(), `action="/security/totp/confirm"`) || w.Header().Get("Cache-Control") != "no-store" ||
		strings.Contains(w.Body.String(), "otpauth://") {
		t.Errorf("begin: %d %s", w.Code, w.Body)
	}
	if !strings.Contains(w.Body.String(), `<section class="panel stack" hx-history="false">`) || w.Header().Get("HX-Replace-Url") != "/security" {
		t.Errorf("secret page: hx-history or HX-Replace-Url missing: %v", w.Header())
	}
	h.fake.confirmTOTP = func(access, code string) ([]string, error) {
		if code != "123456" {
			return nil, chabi.FromChabi("invalid_mfa_code", "x", nil)
		}
		enabled = true
		c := make([]string, 10)
		for i := range c {
			c[i] = "rc-" + string(rune('a'+i))
		}
		return c, nil
	}
	w = h.form("/security/totp/confirm", url.Values{"code": {"000000"}}, cookie)
	if w.Code != 303 || location(w) != "/security?error=invalid_mfa_code&step=confirm" {
		t.Errorf("wrong code: %d %q", w.Code, location(w))
	}
	page = h.do("GET", "/security?step=confirm", "", cookie).Body.String()
	if !strings.Contains(page, `action="/security/totp/confirm"`) || strings.Contains(page, `type="password"`) {
		t.Errorf("confirm step: %s", page)
	}
	w = h.form("/security/totp/confirm", url.Values{"code": {"123456"}}, cookie)
	page = w.Body.String()
	if w.Code != 200 || strings.Count(page, "<code>rc-") != 10 || !strings.Contains(page, `aria-label="Recovery codes"`) ||
		!strings.Contains(page, "Two-step sign-in is on. Save these recovery codes now: they are shown once.") ||
		!strings.Contains(page, "Recovery codes left: 10") || w.Header().Get("Cache-Control") != "no-store" || location(w) != "" {
		t.Errorf("confirm: %d %s", w.Code, page)
	}
	if !strings.Contains(page, `<section class="panel stack" hx-history="false">`) || w.Header().Get("HX-Replace-Url") != "/security" {
		t.Errorf("recovery codes page: hx-history or HX-Replace-Url missing: %v", w.Header())
	}
	if p := h.do("GET", "/security", "", cookie).Body.String(); strings.Contains(p, "hx-history") {
		t.Error("an ordinary security page disables history")
	}
	page = h.do("GET", "/security", "", cookie).Body.String()
	if !strings.Contains(page, "Two-step sign-in is on") || strings.Contains(page, "rc-a") {
		t.Errorf("on again: %s", page)
	}
}

func TestPageSignOut(t *testing.T) {
	h := newHarness(t, nil)
	cookie := h.signedIn(writer)
	w := h.form("/signout", nil, cookie)
	c := setCookies(w)[h.app.cookies.name]
	if w.Code != 303 || location(w) != "/signin?notice=signed_out" || c == nil || c.MaxAge >= 0 || h.fake.n("Logout") != 1 {
		t.Errorf("sign-out: %d %q %v logout=%d", w.Code, location(w), w.Header(), h.fake.n("Logout"))
	}
}

// A session that ends while a page is being served sends the user to /signin.
func TestEndedSessionsGoToSignIn(t *testing.T) {
	h := newHarness(t, nil)
	h.fake.me = func(string) (chabi.Profile, error) {
		return chabi.Profile{}, chabi.FromChabi("invalid_token", "x", nil)
	}
	cookie := h.sessionCookie(h.freshSession())
	w := h.do("GET", "/dashboard", "", cookie)
	c := setCookies(w)[h.app.cookies.name]
	if w.Code != 303 || location(w) != "/signin?notice=session_ended" || c == nil || c.MaxAge >= 0 {
		t.Errorf("revoked session: %d %q %v", w.Code, location(w), w.Header())
	}
	// An expired session whose refresh token is spent.
	h = newHarness(t, nil)
	h.fake.refresh = func(string) (chabiTokens, error) {
		return chabiTokens{}, chabi.FromChabi("refresh_token_reused", "x", nil)
	}
	s := h.freshSession()
	s.ExpiresAt = h.clock.Now().Unix() - 5
	w = h.do("GET", "/sessions", "", h.sessionCookie(s))
	c = setCookies(w)[h.app.cookies.name]
	if w.Code != 303 || location(w) != "/signin?notice=session_ended" || c == nil || c.MaxAge >= 0 {
		t.Errorf("reused refresh token: %d %q %v", w.Code, location(w), w.Header())
	}
	// unauthenticated from Chabi ends the session too (CONTRACT.md 3.4).
	h = newHarness(t, nil)
	h.fake.me = func(string) (chabi.Profile, error) {
		return chabi.Profile{}, chabi.FromChabi("unauthenticated", "x", nil)
	}
	w = h.do("GET", "/dashboard", "", h.sessionCookie(h.freshSession()))
	c = setCookies(w)[h.app.cookies.name]
	if w.Code != 303 || location(w) != "/signin?notice=session_ended" || c == nil || c.MaxAge >= 0 {
		t.Errorf("unauthenticated: %d %q %v", w.Code, location(w), w.Header())
	}
	// Chabi being down is not the end of the session: the cookie stays.
	h = newHarness(t, nil)
	h.fake.me = func(string) (chabi.Profile, error) { return chabi.Profile{}, chabi.Unavailable() }
	w = h.do("GET", "/dashboard", "", h.sessionCookie(h.freshSession()))
	if w.Code != 503 || len(w.Header().Values("Set-Cookie")) != 0 || !strings.Contains(w.Body.String(), "The sign-in service is unavailable. Try again later.") {
		t.Errorf("Chabi down: %d %v %s", w.Code, w.Header(), w.Body)
	}
	// A forged cookie is treated as signed out and cleared.
	w = h.do("GET", "/dashboard", "", "Cookie: "+h.app.cookies.name+"=forged")
	if w.Code != 303 || location(w) != "/signin" || setCookies(w)[h.app.cookies.name] == nil {
		t.Errorf("forged cookie: %d %q %v", w.Code, location(w), w.Header())
	}
}

// Six page loads on an expiring session refresh once, all succeed, and the
// pages (which make two calls each) never use a refresh token twice.
func TestPagesShareOneRefresh(t *testing.T) {
	h := newHarness(t, nil)
	h.signedIn(writer)
	s := h.freshSession()
	s.ExpiresAt = h.clock.Now().Unix() + 5 // inside the 30 s leeway
	cookie := h.sessionCookie(s)
	var mu sync.Mutex
	used := map[string]int{}
	h.fake.refresh = func(rt string) (chabiTokens, error) {
		mu.Lock()
		used[rt]++
		mu.Unlock()
		time.Sleep(50 * time.Millisecond)
		tk := h.tokens()
		tk.RefreshToken = "rt-2"
		return tk, nil
	}
	var wg sync.WaitGroup
	codes := make([]int, 6)
	cookies := make([]string, 6)
	for i := range codes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := h.do("GET", "/dashboard", "", cookie)
			codes[i] = w.Code
			if c := setCookies(w)[h.app.cookies.name]; c != nil {
				cookies[i] = c.Value
			}
		}()
	}
	wg.Wait()
	for i, c := range codes {
		if c != 200 || cookies[i] == "" {
			t.Errorf("request %d: %d, cookie set %v", i, c, cookies[i] != "")
		}
	}
	if used["rt-1"] != 1 || h.fake.n("Refresh") != 1 {
		t.Errorf("refresh used rt-1 %d times, %d calls", used["rt-1"], h.fake.n("Refresh"))
	}
	// One page, two internal calls: the second sees the cookie the first made.
	h2 := newHarness(t, nil)
	h2.signedIn(writer)
	s = h2.freshSession()
	s.ExpiresAt = h2.clock.Now().Unix() + 5
	h2.fake.refresh = func(string) (chabiTokens, error) { return h2.tokens(), nil }
	h2.addNote(writer, "x")
	if w := h2.do("GET", "/dashboard", "", h2.sessionCookie(s)); w.Code != 200 || h2.fake.n("Refresh") != 1 ||
		len(setCookieLines(w, h2.app.cookies.name)) != 1 {
		t.Errorf("one page: %d refreshes %d, cookie lines %v", w.Code, h2.fake.n("Refresh"), w.Header().Values("Set-Cookie"))
	}
}

func TestNoSecretsInPages(t *testing.T) {
	h := newHarness(t, nil)
	h.fake.login = func(e, p string) (chabiTokens, error) { return h.tokens(), nil }
	w := h.form("/signin", url.Values{"email": {"ada@example.com"}, "password": {"hunter2-password"}})
	cookie := "Cookie: " + h.app.cookies.name + "=" + setCookies(w)[h.app.cookies.name].Value
	h.signedIn(writer)
	secrets := []string{h.tokens().AccessToken, "rt-1", "app-secret", testSecret, "hunter2-password"}
	for _, p := range []string{"/", "/dashboard", "/sessions", "/security", "/reports", "/nope"} {
		w := h.do("GET", p, "", cookie)
		for _, s := range secrets {
			if strings.Contains(w.Body.String(), s) || strings.Contains(w.Header().Get("Location"), s) {
				t.Errorf("GET %s shows a secret", p)
			}
		}
	}
}

func TestPageHeaders(t *testing.T) {
	h := newHarness(t, nil)
	cookie := h.signedIn(writer)
	for _, p := range []string{"/", "/signin", "/signup", "/signin/mfa", "/dashboard", "/sessions", "/security", "/reports", "/nope"} {
		w := h.do("GET", p, "", cookie)
		hd := w.Header()
		if p == "/nope" && w.Code != 404 {
			t.Errorf("/nope: %d", w.Code)
		}
		if hd.Get("Content-Security-Policy") != csp || hd.Get("Cache-Control") != "no-store" ||
			!strings.HasPrefix(hd.Get("Content-Type"), "text/html") {
			if w.Code != 303 {
				t.Errorf("GET %s: %v", p, hd)
			}
		}
		if w.Code == 200 || w.Code == 404 {
			body := w.Body.String()
			if !strings.Contains(body, `<meta name="htmx-config" content='{"includeIndicatorStyles":false,"allowEval":false,"allowScriptTags":false,"historyCacheSize":0}'>`) ||
				!strings.Contains(body, `role="status"`) || !strings.Contains(body, `role="alert"`) || !strings.Contains(body, `<html lang="en">`) {
				t.Errorf("GET %s lacks the htmx config or regions", p)
			}
		}
	}
	// Methods other than GET and HEAD on a page are 405 (after the Origin check).
	w := h.form("/dashboard", nil, cookie)
	if w.Code != 405 || w.Header().Get("Allow") != "GET, HEAD" {
		t.Errorf("POST /dashboard: %d %v", w.Code, w.Header())
	}
	if w := h.do("GET", "/notes", ""); w.Code != 405 || w.Header().Get("Allow") != "POST" {
		t.Errorf("GET /notes: %d %v", w.Code, w.Header())
	}
}

func TestPageStaticFiles(t *testing.T) {
	h := newHarness(t, nil)
	w := h.do("GET", "/static/htmx.min.js", "")
	want, err := os.ReadFile("static/htmx.min.js")
	if err != nil || w.Code != 200 || w.Body.String() != string(want) || !strings.Contains(w.Header().Get("Content-Type"), "javascript") {
		t.Fatalf("htmx: %d %v %v", w.Code, err, w.Header())
	}
	sum := sha256.Sum256(want)
	if hex.EncodeToString(sum[:]) != vendoredHTMXSHA256 {
		t.Errorf("static/htmx.min.js is not the vendored release: %x", sum)
	}
	if w := h.do("GET", "/static/styles.css", ""); w.Code != 200 || !strings.Contains(w.Header().Get("Content-Type"), "text/css") {
		t.Errorf("styles: %d %v", w.Code, w.Header())
	}
	for _, p := range []string{"/static/", "/static", "/static/nope.js", "/static/../main.go", "/static/%2e%2e/main.go", "/static/htmx.min.js/"} {
		if w := h.do("GET", p, ""); w.Code != 404 {
			t.Errorf("GET %s: %d", p, w.Code)
		}
	}
	if w := h.do("POST", "/static/htmx.min.js", "", "Origin: "+testOrigin, "Content-Type: application/x-www-form-urlencoded"); w.Code != 405 {
		t.Errorf("POST static: %d", w.Code)
	}
}

// The release recorded in the README; a different file must be recorded there too.
const vendoredHTMXSHA256 = "d6fdc75f204e6bdefa99b69bf1e6d4ac69b8a364f77929f45c13476b4000f717"

func TestStylesHaveNoYellow(t *testing.T) {
	css, err := os.ReadFile("static/styles.css")
	if err != nil {
		t.Fatal(err)
	}
	if m := regexp.MustCompile(`(?i)yellow|amber|orange|gold`).FindString(string(css)); m != "" {
		t.Errorf("the stylesheet mentions %q", m)
	}
}

// The recovery codes are shown once: if the session ends while the page after a
// successful confirm is built, they are still shown (from the answer already
// in hand), with a notice to sign in again. Never in a URL.
func TestRecoveryCodesSurviveASessionThatEndsAfterConfirm(t *testing.T) {
	h := newHarness(t, nil)
	cookie := h.signedIn(writer)
	h.fake.confirmTOTP = func(access, code string) ([]string, error) { return []string{"rc-a", "rc-b"}, nil }
	h.fake.mfa = func(string) (chabi.MFAStatus, error) {
		return chabi.MFAStatus{}, chabi.FromChabi("invalid_token", "x", nil)
	}
	w := h.form("/security/totp/confirm", url.Values{"code": {"123456"}}, cookie)
	page := w.Body.String()
	if w.Code != 200 || location(w) != "" || !strings.Contains(page, "<code>rc-a</code>") || !strings.Contains(page, "<code>rc-b</code>") ||
		!strings.Contains(page, "sign in again") || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("confirm after the session ended: %d %q %s", w.Code, location(w), page)
	}
	if c := setCookies(w)[h.app.cookies.name]; c == nil || c.MaxAge >= 0 {
		t.Error("the ended session's cookie was not cleared")
	}
	if strings.Contains(page, `href="/dashboard"`) {
		t.Error("signed-in navigation shown for an ended session")
	}
}
