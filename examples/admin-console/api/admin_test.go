package main

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rabbicse/chabi/examples/admin-console/api/chabi"
)

// sessionCookieSet reports whether the response sets a session cookie with a
// value (a clear has none).
func (h *harness) sessionCookieSet(w *httptest.ResponseRecorder) bool {
	for _, l := range w.Header().Values("Set-Cookie") {
		if strings.HasPrefix(l, h.app.cookies.name+"=") && !strings.HasPrefix(l, h.app.cookies.name+"=;") {
			return true
		}
	}
	return false
}

// A user without chabi:admin gets no console session: 403 not_admin, no
// session cookie, and the Chabi session that sign-in opened is ended.
func TestSignInRequiresAdmin(t *testing.T) {
	cases := map[string]func(string) (chabi.Introspection, error){
		"no chabi:admin": notAdmin,
		"chabi:admin as a role name only": func(string) (chabi.Introspection, error) {
			in, _ := notAdmin("")
			in.Roles = []string{"chabi:admin"}
			return in, nil
		},
		"no tenant": func(string) (chabi.Introspection, error) {
			in, _ := adminIntrospection("")
			in.TenantID = ""
			return in, nil
		},
	}
	for name, introspect := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, nil)
			h.fake.login = func(e, p string) (chabi.Tokens, error) { return h.tokens(), nil }
			h.fake.introspect = introspect
			w := h.post("POST", "/bff/signin", `{"email":"ada@example.com","password":"pw"}`)
			if w.Code != 403 || errorCode(t, w) != "not_admin" {
				t.Fatalf("%d %s", w.Code, w.Body)
			}
			if h.sessionCookieSet(w) {
				t.Errorf("a session cookie was set: %v", w.Header().Values("Set-Cookie"))
			}
			if lo := h.fake.loggedOut; len(lo) != 1 || lo[0] != "rt-1" {
				t.Errorf("the Chabi session was not ended: logged out %v", lo)
			}
			if strings.Contains(w.Body.String(), h.tokens().AccessToken[:40]) || strings.Contains(w.Body.String(), "rt-1") {
				t.Errorf("a token in the body: %s", w.Body)
			}
		})
	}

	t.Run("after the MFA step", func(t *testing.T) {
		h := newHarness(t, nil)
		h.fake.introspect = notAdmin
		h.fake.loginMFA = func(mt, code string) (chabi.Tokens, error) { return h.tokens(), nil }
		v, err := h.app.cookies.mfa.Seal(h.app.cookies.mfaName, mfaData{MFAToken: "m", ExpiresAt: h.clock.Now().Unix() + 300})
		if err != nil {
			t.Fatal(err)
		}
		w := h.post("POST", "/bff/signin/mfa", `{"code":"123456"}`, "Cookie: "+h.app.cookies.mfaName+"="+v)
		if w.Code != 403 || errorCode(t, w) != "not_admin" || h.sessionCookieSet(w) {
			t.Fatalf("%d %s %v", w.Code, w.Body, w.Header().Values("Set-Cookie"))
		}
		if c := setCookies(w)[h.app.cookies.mfaName]; c == nil || c.MaxAge >= 0 {
			t.Error("the MFA cookie was not cleared")
		}
		if len(h.fake.loggedOut) != 1 {
			t.Error("the Chabi session was not ended")
		}
	})

	t.Run("introspection fails", func(t *testing.T) {
		h := newHarness(t, nil)
		h.fake.login = func(e, p string) (chabi.Tokens, error) { return h.tokens(), nil }
		h.fake.introspect = func(string) (chabi.Introspection, error) { return chabi.Introspection{}, chabi.Unavailable() }
		w := h.post("POST", "/bff/signin", `{"email":"ada@example.com","password":"pw"}`)
		if w.Code != 503 || errorCode(t, w) != "chabi_unavailable" || h.sessionCookieSet(w) {
			t.Fatalf("%d %s %v", w.Code, w.Body, w.Header().Values("Set-Cookie"))
		}
		if len(h.fake.loggedOut) != 1 {
			t.Error("the Chabi session was not ended")
		}
	})

	t.Run("inactive token", func(t *testing.T) {
		h := newHarness(t, nil)
		h.fake.login = func(e, p string) (chabi.Tokens, error) { return h.tokens(), nil }
		h.fake.introspect = func(string) (chabi.Introspection, error) { return chabi.Introspection{}, nil }
		w := h.post("POST", "/bff/signin", `{"email":"ada@example.com","password":"pw"}`)
		if w.Code != 401 || errorCode(t, w) != "invalid_token" || h.sessionCookieSet(w) {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
	})
}

// The tenant in the cookie is introspection's tid, not the token's or the
// browser's.
func TestSignInStoresTheTenantFromIntrospection(t *testing.T) {
	h := newHarness(t, nil)
	h.fake.login = func(e, p string) (chabi.Tokens, error) { return h.tokens(), nil }
	h.fake.introspect = func(string) (chabi.Introspection, error) {
		in, _ := adminIntrospection("")
		in.TenantID = "t-from-introspection"
		return in, nil
	}
	w := h.post("POST", "/bff/signin", `{"email":"ada@example.com","password":"pw","tenant_id":"t2"}`)
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var got sessionData
	if err := h.app.cookies.session.Open(h.app.cookies.name, setCookies(w)[h.app.cookies.name].Value, &got); err != nil {
		t.Fatal(err)
	}
	if got.TenantID != "t-from-introspection" {
		t.Errorf("tenant %q, want introspection's", got.TenantID)
	}
}

func TestMe(t *testing.T) {
	h := newHarness(t, nil)
	w := h.do("GET", "/bff/me", "", h.sessionCookie(h.freshSession()))
	want := `{"user_id":"user-ada","email":"ada@example.com","tenant_id":"t1","console_client_id":"app-bff"}`
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != want {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if h.fake.n("Introspect") != 1 {
		t.Errorf("/bff/me introspected %d times, want 1 (the live check)", h.fake.n("Introspect"))
	}
}

// An administrator whose chabi:admin goes away mid-session is signed out at
// the next /bff/me or management call.
func TestRevokedAdminSignedOut(t *testing.T) {
	t.Run("/bff/me", func(t *testing.T) {
		h := newHarness(t, nil)
		h.fake.introspect = notAdmin
		w := h.do("GET", "/bff/me", "", h.sessionCookie(h.freshSession()))
		if w.Code != 403 || errorCode(t, w) != "not_admin" {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		if c := setCookies(w)[h.app.cookies.name]; c == nil || c.MaxAge >= 0 {
			t.Error("the session cookie was not cleared")
		}
		if lo := h.fake.loggedOut; len(lo) != 1 || lo[0] != "rt-1" {
			t.Errorf("the Chabi session was not ended: %v", lo)
		}
	})
	t.Run("/bff/me with an inactive token", func(t *testing.T) {
		h := newHarness(t, nil)
		h.fake.introspect = func(string) (chabi.Introspection, error) { return chabi.Introspection{}, nil }
		w := h.do("GET", "/bff/me", "", h.sessionCookie(h.freshSession()))
		if c := setCookies(w)[h.app.cookies.name]; w.Code != 401 || errorCode(t, w) != "invalid_token" || c == nil || c.MaxAge >= 0 {
			t.Fatalf("%d %s, cookie %v", w.Code, w.Body, c)
		}
	})
	t.Run("/bff/me with another tenant", func(t *testing.T) {
		h := newHarness(t, nil)
		h.fake.introspect = func(string) (chabi.Introspection, error) {
			in, _ := adminIntrospection("")
			in.TenantID = "t2"
			return in, nil
		}
		w := h.do("GET", "/bff/me", "", h.sessionCookie(h.freshSession()))
		if c := setCookies(w)[h.app.cookies.name]; w.Code != 403 || errorCode(t, w) != "not_admin" || c == nil || c.MaxAge >= 0 {
			t.Fatalf("%d %s, cookie %v", w.Code, w.Body, c)
		}
	})
	t.Run("management call", func(t *testing.T) {
		h := newHarness(t, nil)
		h.fake.introspect = notAdmin
		h.fake.manage = func(string, chabi.ManageRequest) (chabi.ManageResponse, error) {
			return chabi.ManageResponse{}, chabi.FromChabi("forbidden", "no", nil)
		}
		w := h.do("GET", "/bff/users", "", h.sessionCookie(h.freshSession()))
		if w.Code != 403 || errorCode(t, w) != "not_admin" {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		if c := setCookies(w)[h.app.cookies.name]; c == nil || c.MaxAge >= 0 {
			t.Error("the session cookie was not cleared")
		}
		if len(h.fake.loggedOut) != 1 {
			t.Error("the Chabi session was not ended")
		}
	})
	t.Run("management call with an inactive token", func(t *testing.T) {
		h := newHarness(t, nil)
		h.fake.introspect = func(string) (chabi.Introspection, error) { return chabi.Introspection{}, nil }
		h.fake.manage = func(string, chabi.ManageRequest) (chabi.ManageResponse, error) {
			return chabi.ManageResponse{}, chabi.FromChabi("forbidden", "no", nil)
		}
		w := h.do("GET", "/bff/users", "", h.sessionCookie(h.freshSession()))
		if c := setCookies(w)[h.app.cookies.name]; w.Code != 401 || errorCode(t, w) != "invalid_token" || c == nil || c.MaxAge >= 0 {
			t.Fatalf("%d %s, cookie %v", w.Code, w.Body, c)
		}
	})
	t.Run("forbidden while still an administrator stands", func(t *testing.T) {
		h := newHarness(t, nil)
		h.fake.manage = func(string, chabi.ManageRequest) (chabi.ManageResponse, error) {
			return chabi.ManageResponse{}, chabi.FromChabi("forbidden", "no", nil)
		}
		w := h.do("GET", "/bff/users", "", h.sessionCookie(h.freshSession()))
		if w.Code != 403 || errorCode(t, w) != "forbidden" || len(w.Header().Values("Set-Cookie")) != 0 {
			t.Fatalf("%d %s %v", w.Code, w.Body, w.Header().Values("Set-Cookie"))
		}
		if len(h.fake.loggedOut) != 0 {
			t.Error("an administrator was signed out")
		}
	})
}
