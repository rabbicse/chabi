// Package web holds the response headers, cookie helpers and CSRF check that
// both example programs share.
package web

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"strings"
)

// Secure sets the security headers on every response.
func Secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func hostName(name string) {
	if !strings.HasPrefix(name, "__Host-") {
		panic("web: cookie name must start with __Host-: " + name)
	}
}

// SetCookie sets a session cookie: Secure, HttpOnly, SameSite=Lax, Path=/, no Domain.
func SetCookie(w http.ResponseWriter, name, value string) {
	hostName(name)
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

// ClearCookie expires the cookie with the same attributes.
func ClearCookie(w http.ResponseWriter, name string) {
	hostName(name)
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

// RandomID returns 32 random bytes, base64url encoded.
func RandomID() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// CSRFOK compares two tokens in constant time; empty values never match.
func CSRFOK(want, got string) bool {
	if want == "" || got == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(want), []byte(got)) == 1
}
