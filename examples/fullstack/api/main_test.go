package main

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/keyora/src/guard"
	"github.com/rabbicse/keyora/src/jwt"
)

const (
	issuer   = "https://id.test"
	audience = "web-client"
)

type harness struct {
	t      *testing.T
	api    http.Handler
	signer jwt.Signer
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(jwt.JWKS{Keys: []jwt.JWK{jwt.PublicJWK("k1", &key.PublicKey)}})
	}))
	t.Cleanup(jwks.Close)
	g, err := guard.New(guard.Config{Issuer: issuer, Audience: audience, JWKSURL: jwks.URL})
	if err != nil {
		t.Fatal(err)
	}
	return &harness{t: t, api: securityHeaders(routes(g, newNoteStore())), signer: jwt.Signer{Key: key, KeyID: "k1"}}
}

// token mints an access token like Keyora's, for the given user and grants.
func (h *harness) token(sub string, roles, perms []string, mod ...func(*jwt.Claims)) string {
	c := jwt.Claims{Issuer: issuer, Subject: sub, Audience: jwt.Audience{audience}, Email: sub + "@example.com",
		ExpiresAt: time.Now().Add(time.Minute).Unix(), TokenUse: jwt.UseAccess, Roles: roles, Permissions: perms}
	for _, m := range mod {
		m(&c)
	}
	tok, err := h.signer.Sign(c)
	if err != nil {
		h.t.Fatal(err)
	}
	return tok
}

func (h *harness) do(method, path, token, body string) (int, map[string]any) {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.api.ServeHTTP(rec, req)
	var out map[string]any
	json.Unmarshal(rec.Body.Bytes(), &out)
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		h.t.Fatalf("%s %s: security headers missing", method, path)
	}
	return rec.Code, out
}

func (h *harness) expect(name string, gotStatus int, want int) {
	h.t.Helper()
	if gotStatus != want {
		h.t.Errorf("%s: status %d, want %d", name, gotStatus, want)
	}
}

func TestAuthentication(t *testing.T) {
	h := newHarness(t)
	reader := []string{"notes:read"}
	h.expect("no token", status(h.do("GET", "/api/notes", "", "")), 401)
	h.expect("garbage token", status(h.do("GET", "/api/notes", "not-a-jwt", "")), 401)
	h.expect("valid token", status(h.do("GET", "/api/notes", h.token("ada", nil, reader), "")), 200)
	h.expect("expired", status(h.do("GET", "/api/notes", h.token("ada", nil, reader, func(c *jwt.Claims) { c.ExpiresAt = time.Now().Add(-time.Minute).Unix() }), "")), 401)
	h.expect("other audience", status(h.do("GET", "/api/notes", h.token("ada", nil, reader, func(c *jwt.Claims) { c.Audience = jwt.Audience{"other-app"} }), "")), 401)
	h.expect("other issuer", status(h.do("GET", "/api/notes", h.token("ada", nil, reader, func(c *jwt.Claims) { c.Issuer = "https://evil.test" }), "")), 401)
	h.expect("ID token", status(h.do("GET", "/api/notes", h.token("ada", nil, reader, func(c *jwt.Claims) { c.TokenUse = jwt.UseID }), "")), 401)
	h.expect("health is public", status(h.do("GET", "/healthz", "", "")), 200)
	h.expect("unknown path", status(h.do("GET", "/api/secret", "", "")), 404)
}

func TestAuthorization(t *testing.T) {
	h := newHarness(t)
	reader := h.token("rita", []string{"reader"}, []string{"notes:read"})
	ada := h.token("ada", []string{"writer"}, []string{"notes:read", "notes:write"})
	bob := h.token("bob", []string{"writer"}, []string{"notes:read", "notes:write"})
	editor := h.token("eve", []string{"editor"}, []string{"notes:read", "notes:write"})
	nobody := h.token("nina", nil, nil)

	h.expect("no permission to read", status(h.do("GET", "/api/notes", nobody, "")), 403)
	h.expect("reader cannot write", status(h.do("POST", "/api/notes", reader, `{"text":"hi"}`)), 403)
	code, n := h.do("POST", "/api/notes", ada, `{"text":"  ada's note  "}`)
	h.expect("writer writes", code, 201)
	if n["text"] != "ada's note" || n["author"] != "ada@example.com" || n["author_id"] != "ada" {
		t.Fatalf("note not attributed to the token's subject: %v", n)
	}
	id := n["id"].(string)

	for name, body := range map[string]string{
		"empty": `{"text":"   "}`, "too long": `{"text":"` + strings.Repeat("x", 501) + `"}`,
		"control": `{"text":"a\u0000b"}`, "unknown field": `{"text":"x","author":"eve"}`, "not json": `text=x`,
	} {
		h.expect("rejects "+name, status(h.do("POST", "/api/notes", ada, body)), 400)
	}

	h.expect("another writer cannot delete", status(h.do("DELETE", "/api/notes/"+id, bob, "")), 403)
	h.expect("author deletes", status(h.do("DELETE", "/api/notes/"+id, ada, "")), 204)
	h.expect("gone", status(h.do("DELETE", "/api/notes/"+id, ada, "")), 404)

	_, n = h.do("POST", "/api/notes", bob, `{"text":"bob's"}`)
	h.expect("editor deletes any note", status(h.do("DELETE", "/api/notes/"+n["id"].(string), editor, "")), 204)

	h.expect("writer cannot see reports", status(h.do("GET", "/api/reports", ada, "")), 403)
	code, r := h.do("GET", "/api/reports", editor, "")
	h.expect("editor sees reports", code, 200)
	if r["total_notes"] != float64(1) {
		t.Fatalf("report: %v", r)
	}
}

func status(code int, _ map[string]any) int { return code }
