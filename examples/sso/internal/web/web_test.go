package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSecureHeaders(t *testing.T) {
	want := map[string]string{
		"X-Frame-Options":         "DENY",
		"Content-Security-Policy": "default-src 'none'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'",
		"Referrer-Policy":         "no-referrer",
		"Cache-Control":           "no-store",
	}
	h := Secure(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
		}
	}))
	for _, path := range []string{"/", "/missing"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		for k, v := range want {
			if got := rec.Header().Get(k); got != v {
				t.Errorf("%s %s = %q, want %q", path, k, got, v)
			}
		}
	}
}

func TestCookieAttributes(t *testing.T) {
	rec := httptest.NewRecorder()
	SetCookie(rec, "__Host-signin", "v")
	line := rec.Header().Get("Set-Cookie")
	for _, a := range []string{"Secure", "HttpOnly", "SameSite=Lax", "Path=/"} {
		if !strings.Contains(line, a) {
			t.Errorf("%q lacks %s", line, a)
		}
	}
	if strings.Contains(line, "Domain") {
		t.Errorf("%q has Domain", line)
	}
	rec = httptest.NewRecorder()
	ClearCookie(rec, "__Host-signin")
	line = rec.Header().Get("Set-Cookie")
	for _, a := range []string{"Secure", "HttpOnly", "SameSite=Lax", "Path=/", "Max-Age=0"} {
		if !strings.Contains(line, a) {
			t.Errorf("clear %q lacks %s", line, a)
		}
	}
	mustPanic(t, func() { SetCookie(httptest.NewRecorder(), "signin", "v") })
	mustPanic(t, func() { ClearCookie(httptest.NewRecorder(), "signin") })
}

func mustPanic(t *testing.T, f func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Error("expected panic")
		}
	}()
	f()
}

func TestCSRFOK(t *testing.T) {
	if !CSRFOK("abc", "abc") {
		t.Error("equal should pass")
	}
	for _, c := range [][2]string{{"abc", "abd"}, {"", "abc"}, {"abc", ""}, {"", ""}} {
		if CSRFOK(c[0], c[1]) {
			t.Errorf("%q vs %q should fail", c[0], c[1])
		}
	}
}

func TestRandomID(t *testing.T) {
	a, b := RandomID(), RandomID()
	if a == b || len(a) != 43 {
		t.Errorf("bad ids %q %q", a, b)
	}
}
