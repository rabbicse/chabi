package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/jwt"
)

func bearer(tok string) string { return "Authorization: Bearer " + tok }

func TestBearerMissingToken(t *testing.T) {
	h := newHarness(t, nil)
	cookie := h.sessionCookie(h.freshSession())
	for _, hs := range [][]string{nil, {cookie}, {"Authorization: Basic eDp5"}, {"Authorization: Bearer"}, {"Authorization: Bearer "}} {
		w := h.do("GET", "/api/me", "", hs...)
		if w.Code != 401 || errorCode(t, w) != "missing_token" || w.Header().Get("WWW-Authenticate") != `Bearer error="missing_token"` {
			t.Errorf("%v: %d %s %q", hs, w.Code, w.Body, w.Header().Get("WWW-Authenticate"))
		}
	}
	// The scheme is case-insensitive.
	if w := h.do("GET", "/api/me", "", "Authorization: bEaReR "+h.tokens().AccessToken); w.Code != 200 {
		t.Errorf("lower-case scheme: %d %s", w.Code, w.Body)
	}
}

func TestBearerAPIMe(t *testing.T) {
	h := newHarness(t, nil)
	w := h.do("GET", "/api/me", "", bearer(h.tokens().AccessToken))
	want := `{"sub":"user-ada","email":"ada@example.com","roles":["writer"],"permissions":["notes:read","notes:write"],"session_id":"sid-ada"}`
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != want {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if h.fake.n("Me")+h.fake.n("Introspect") != 0 {
		t.Error("/api called Chabi for more than the key set")
	}
}

// rawToken signs any header and payload with the test key.
func rawToken(t *testing.T, header, payload map[string]any) string {
	t.Helper()
	enc := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	input := enc(header) + "." + enc(payload)
	sig := signRS512(t, input)
	return input + "." + sig
}

func payloadFor(now time.Time) map[string]any {
	return map[string]any{"iss": testIssuer, "sub": "user-ada", "aud": testClientID, "exp": now.Add(15 * time.Minute).Unix(),
		"sid": "sid-ada", "email": "ada@example.com", "token_use": "access", "roles": []string{"writer"},
		"permissions": []string{"notes:read"}}
}

// Each rule of CONTRACT.md section 4.3 refuses a token that breaks only that rule.
func TestBearerTokenChecks(t *testing.T) {
	h := newHarness(t, nil)
	now := h.clock.Now()
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	// A key published without an alg, and one for RS256 only.
	noAlg := jwt.PublicJWK("k-noalg", &signingKey(t).PublicKey)
	noAlg.Alg = ""
	h.jwks.add(noAlg)
	rs256 := jwt.PublicJWK("k-256", &signingKey(t).PublicKey)
	rs256.Alg = "RS256"
	h.jwks.add(rs256)
	// A key with an empty kid, so only rule 1 refuses a token without one.
	emptyKID := jwt.PublicJWK("", &signingKey(t).PublicKey)
	emptyKID.Alg = "RS512"
	h.jwks.add(emptyKID)

	edit := func(f func(*TestClaims)) string { return tokenFor(t, now, f) }
	good := edit(nil)
	parts := strings.Split(good, ".")
	cases := []struct {
		rule, token, code string
	}{
		{"1 not three parts", parts[0] + "." + parts[1], "invalid_token"},
		{"1 alg not the pinned one", sign(t, jwt.Signer{Key: signingKey(t), KeyID: testKID, Algorithm: jwt.RS256}, claimsAt(now)), "invalid_token"},
		// Signed with the pinned alg under the kid of a key published for RS256:
		// only the key's own alg refuses it.
		{"2 key published for another alg", sign(t, jwt.Signer{Key: signingKey(t), KeyID: "k-256", Algorithm: jwt.RS512}, claimsAt(now)), "invalid_token"},
		{"1 alg none", rawUnsigned(map[string]any{"alg": "none", "kid": testKID}, payloadFor(now)), "invalid_token"},
		{"1 empty kid", rawToken(t, map[string]any{"alg": "RS512", "kid": ""}, payloadFor(now)), "invalid_token"},
		{"2 unknown kid", sign(t, jwt.Signer{Key: signingKey(t), KeyID: "k-unknown", Algorithm: jwt.RS512}, claimsAt(now)), "invalid_token"},
		{"2 key without the pinned alg", sign(t, jwt.Signer{Key: signingKey(t), KeyID: "k-noalg", Algorithm: jwt.RS512}, claimsAt(now)), "invalid_token"},
		{"3 signature by another key", sign(t, jwt.Signer{Key: other, KeyID: testKID, Algorithm: jwt.RS512}, claimsAt(now)), "invalid_token"},
		{"3 signature tampered", parts[0] + "." + parts[1] + "." + flip(parts[2]), "invalid_token"},
		{"4 expired", edit(func(c *TestClaims) { c.ExpiresAt = now.Add(-6 * time.Second).Unix() }), "token_expired"},
		{"4 no exp", edit(func(c *TestClaims) { c.ExpiresAt = 0 }), "token_expired"},
		{"4 not yet valid", edit(func(c *TestClaims) { c.NotBefore = now.Add(6 * time.Second).Unix() }), "invalid_token"},
		{"5 issuer", edit(func(c *TestClaims) { c.Issuer = testIssuer + "/" }), "invalid_token"},
		{"6 audience", edit(func(c *TestClaims) { c.Audience = jwt.Audience{"other-app"} }), "invalid_token"},
		{"7 ID token", edit(func(c *TestClaims) { c.TokenUse = jwt.UseID }), "invalid_token"},
		{"7 no token_use", edit(func(c *TestClaims) { c.TokenUse = "" }), "invalid_token"},
		{"8 no sub", edit(func(c *TestClaims) { c.Subject = "" }), "invalid_token"},
		{"8 no sid (client credentials)", edit(func(c *TestClaims) { c.SessionID = "" }), "invalid_token"},
	}
	for _, tc := range cases {
		w := h.do("GET", "/api/me", "", bearer(tc.token))
		if w.Code != 401 || errorCode(t, w) != tc.code || w.Header().Get("WWW-Authenticate") != `Bearer error="`+tc.code+`"` {
			t.Errorf("rule %s: %d %s", tc.rule, w.Code, w.Body)
		}
	}
	// Within the 5 second leeway both ways, and an array audience.
	for name, tok := range map[string]string{
		"exp 4 s ago":    edit(func(c *TestClaims) { c.ExpiresAt = now.Add(-4 * time.Second).Unix() }),
		"nbf in 4 s":     edit(func(c *TestClaims) { c.NotBefore = now.Add(4 * time.Second).Unix() }),
		"array audience": edit(func(c *TestClaims) { c.Audience = jwt.Audience{"other-app", testClientID} }),
		"good":           good,
	} {
		if w := h.do("GET", "/api/me", "", bearer(tok)); w.Code != 200 {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
}

func TestAPIAudiences(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.Audiences = []string{"mobile-app", "other-app"} })
	now := h.clock.Now()
	for aud, want := range map[string]int{"mobile-app": 200, "other-app": 200, testClientID: 401, "evil": 401} {
		tok := tokenFor(t, now, func(c *TestClaims) { c.Audience = jwt.Audience{aud} })
		if w := h.do("GET", "/api/me", "", bearer(tok)); w.Code != want {
			t.Errorf("aud %s on /api: %d, want %d", aud, w.Code, want)
		}
	}
	// The cookie's token is checked against CHABI_CLIENT_ID only.
	s := h.freshSession()
	s.AccessToken = tokenFor(t, now, func(c *TestClaims) { c.Audience = jwt.Audience{"mobile-app"} })
	h.fake.me = nil
	if w := h.do("GET", "/bff/me", "", h.sessionCookie(s)); w.Code != 401 || errorCode(t, w) != "invalid_token" {
		t.Errorf("a mobile token in the cookie: %d %s", w.Code, w.Body)
	}
}

func TestJWKSRefetchIsRateLimited(t *testing.T) {
	h := newHarness(t, nil)
	now := h.clock.Now()
	tok := func(kid string) string {
		return sign(t, jwt.Signer{Key: signingKey(t), KeyID: kid, Algorithm: jwt.RS512}, claimsAt(now))
	}
	h.do("GET", "/api/me", "", bearer(tok(testKID)))
	for range 5 {
		h.do("GET", "/api/me", "", bearer(tok("made-up")))
	}
	if n := h.jwks.fetches.Load(); n != 1 {
		t.Errorf("%d key set fetches within 30 s, want 1", n)
	}
	h.clock.Add(31 * time.Second)
	h.do("GET", "/api/me", "", bearer(tok("made-up")))
	if n := h.jwks.fetches.Load(); n != 2 {
		t.Errorf("%d fetches after 30 s, want 2", n)
	}
	// Known keys are cached for five minutes.
	h.clock.Add(time.Minute)
	h.do("GET", "/api/me", "", bearer(tok(testKID)))
	if n := h.jwks.fetches.Load(); n != 2 {
		t.Errorf("%d fetches for a known key, want 2", n)
	}
	h.clock.Add(5 * time.Minute)
	if w := h.do("GET", "/api/me", "", bearer(tokenFor(t, h.clock.Now(), nil))); w.Code != 200 {
		t.Errorf("after the cache expired: %d", w.Code)
	}
	// The stale key answered at once; the refetch runs in the background.
	for deadline := time.Now().Add(2 * time.Second); h.jwks.fetches.Load() < 3 && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	if n := h.jwks.fetches.Load(); n != 3 {
		t.Errorf("%d fetches after five minutes, want 3", n)
	}
}

func claimsAt(now time.Time) jwt.Claims {
	return jwt.Claims{Issuer: testIssuer, Subject: "user-ada", Audience: jwt.Audience{testClientID},
		ExpiresAt: now.Add(15 * time.Minute).Unix(), SessionID: "sid-ada", TokenUse: jwt.UseAccess}
}

func flip(s string) string {
	b := []byte(s)
	if b[10] == 'A' {
		b[10] = 'B'
	} else {
		b[10] = 'A'
	}
	return string(b)
}

func rawUnsigned(header, payload map[string]any) string {
	enc := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	return enc(header) + "." + enc(payload) + "."
}

func signRS512(t *testing.T, input string) string {
	t.Helper()
	sum := sha512.Sum512([]byte(input))
	sig, err := rsa.SignPKCS1v15(nil, signingKey(t), crypto.SHA512, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(sig)
}
