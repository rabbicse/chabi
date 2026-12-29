package jwt

import (
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

var (
	testKey, _  = rsa.GenerateKey(rand.Reader, 2048)
	otherKey, _ = rsa.GenerateKey(rand.Reader, 2048)
	now         = time.Unix(1_900_000_000, 0)
)

// keys resolves k1 for every supported algorithm, so these tests exercise
// Verify's own checks; alg_test.go covers keys bound to one algorithm.
func keys(kid string, _ Algorithm) (*rsa.PublicKey, bool) {
	if kid == "k1" {
		return &testKey.PublicKey, true
	}
	return nil, false
}

func valid() Claims {
	return Claims{Issuer: "https://id.test", Subject: "user-1", Audience: Audience{"app-1"},
		ExpiresAt: now.Add(time.Hour).Unix(), NotBefore: now.Unix(), IssuedAt: now.Unix(),
		TenantID: "t1", Roles: []string{"editor"}, Permissions: []string{"orders:read"}}
}

func sign(t testing.TB, c Claims) string {
	t.Helper()
	tok, err := Signer{Key: testKey, KeyID: "k1"}.Sign(c)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func check() Validation {
	return Validation{Issuer: "https://id.test", Audience: "app-1", Now: func() time.Time { return now }}
}

// forge builds a token with an arbitrary header and signature.
func forge(header map[string]any, c Claims, sign func(input string) []byte) string {
	h, _ := json.Marshal(header)
	p, _ := json.Marshal(c)
	input := b64.EncodeToString(h) + "." + b64.EncodeToString(p)
	return input + "." + b64.EncodeToString(sign(input))
}

func rs256(key *rsa.PrivateKey) func(string) []byte {
	return func(input string) []byte {
		sum := sha256.Sum256([]byte(input))
		sig, _ := rsa.SignPKCS1v15(nil, key, crypto.SHA256, sum[:])
		return sig
	}
}

func TestRoundTrip(t *testing.T) {
	got, err := Verify(sign(t, valid()), keys, check())
	if err != nil {
		t.Fatal(err)
	}
	if got.Subject != "user-1" || got.TenantID != "t1" || !got.HasRole("editor") || !got.HasPermission("orders:read") || got.HasPermission("x") {
		t.Fatalf("claims not preserved: %+v", got)
	}
}

func TestVerifyRejects(t *testing.T) {
	good := sign(t, valid())
	parts := strings.Split(good, ".")
	with := func(mod func(*Claims)) string { c := valid(); mod(&c); return sign(t, c) }

	// Classic algorithm confusion: an HS256 token keyed with the RSA public key.
	pubDER, _ := x509.MarshalPKIXPublicKey(&testKey.PublicKey)
	hs256 := forge(map[string]any{"alg": "HS256", "kid": "k1"}, valid(), func(in string) []byte {
		m := hmac.New(sha256.New, pubDER)
		m.Write([]byte(in))
		return m.Sum(nil)
	})
	sigBytes, _ := b64.DecodeString(parts[2])
	shortSig := parts[0] + "." + parts[1] + "." + b64.EncodeToString(sigBytes[:len(sigBytes)-3])
	flipped := append([]byte{}, sigBytes...)
	flipped[len(flipped)/2] ^= 0x01
	bitFlip := parts[0] + "." + parts[1] + "." + b64.EncodeToString(flipped)
	// A truncated token must be malformed, not merely a bad signature. Cutting
	// an arbitrary number of characters can leave valid base64 (a shorter
	// signature), so cut until the signature's length leaves a remainder of 1
	// when divided by 4, which no base64 encoding can produce.
	clipped := good[:len(good)-1]
	for (len(clipped)-strings.LastIndex(clipped, ".")-1)%4 != 1 {
		clipped = clipped[:len(clipped)-1]
	}
	tamperedPayload, _ := json.Marshal(func() Claims { c := valid(); c.Subject = "admin"; return c }())

	cases := []struct {
		name  string
		token string
		v     Validation
		want  error
	}{
		{"alg none", forge(map[string]any{"alg": "none", "kid": "k1"}, valid(), func(string) []byte { return []byte("x") }), check(), ErrAlgorithm},
		{"alg none empty signature", strings.TrimRight(forge(map[string]any{"alg": "none", "kid": "k1"}, valid(), func(string) []byte { return nil }), "."), check(), ErrMalformed},
		{"alg HS256 confusion", hs256, check(), ErrAlgorithm},
		{"alg PS512", forge(map[string]any{"alg": "PS512", "kid": "k1"}, valid(), rs256(testKey)), check(), ErrAlgorithm},
		{"alg ES256", forge(map[string]any{"alg": "ES256", "kid": "k1"}, valid(), rs256(testKey)), check(), ErrAlgorithm},
		{"alg missing", forge(map[string]any{"kid": "k1"}, valid(), rs256(testKey)), check(), ErrAlgorithm},
		{"alg RS512 over an RS256 signature", forge(map[string]any{"alg": "RS512", "kid": "k1"}, valid(), rs256(testKey)), check(), ErrSignature},
		{"alg lowercase", forge(map[string]any{"alg": "rs256", "kid": "k1"}, valid(), rs256(testKey)), check(), ErrAlgorithm},
		{"signed by another key", forge(map[string]any{"alg": "RS256", "kid": "k1"}, valid(), rs256(otherKey)), check(), ErrSignature},
		{"unknown kid", forge(map[string]any{"alg": "RS256", "kid": "k2"}, valid(), rs256(testKey)), check(), ErrUnknownKey},
		{"missing kid", forge(map[string]any{"alg": "RS256"}, valid(), rs256(testKey)), check(), ErrUnknownKey},
		{"tampered payload", parts[0] + "." + b64.EncodeToString(tamperedPayload) + "." + parts[2], check(), ErrSignature},
		{"short signature", shortSig, check(), ErrSignature},
		{"one bit flipped in signature", bitFlip, check(), ErrSignature},
		{"clipped token", clipped, check(), ErrMalformed},
		{"expired", with(func(c *Claims) { c.ExpiresAt = now.Add(-time.Second).Unix() }), check(), ErrExpired},
		{"expires exactly now", with(func(c *Claims) { c.ExpiresAt = now.Unix() }), check(), ErrExpired},
		{"no expiry", with(func(c *Claims) { c.ExpiresAt = 0 }), check(), ErrExpired},
		{"not yet valid", with(func(c *Claims) { c.NotBefore = now.Add(time.Minute).Unix() }), check(), ErrNotYetValid},
		{"wrong issuer", with(func(c *Claims) { c.Issuer = "https://evil.test" }), check(), ErrIssuer},
		{"wrong audience", with(func(c *Claims) { c.Audience = Audience{"other-app"} }), check(), ErrAudience},
		{"no audience", with(func(c *Claims) { c.Audience = nil }), check(), ErrAudience},
		{"two segments", parts[0] + "." + parts[1], check(), ErrMalformed},
		{"four segments", good + ".x", check(), ErrMalformed},
		{"empty", "", check(), ErrMalformed},
		{"padded base64", parts[0] + "=." + parts[1] + "." + parts[2], check(), ErrMalformed},
		{"header not json", b64.EncodeToString([]byte("nope")) + "." + parts[1] + "." + parts[2], check(), ErrMalformed},
		{"oversized", good + strings.Repeat("A", MaxTokenBytes), check(), ErrMalformed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Verify(tc.token, keys, tc.v)
			if !errors.Is(err, tc.want) || c != nil {
				t.Fatalf("got claims=%v err=%v, want %v", c, err, tc.want)
			}
		})
	}
}

func TestLeewayAndOptionalChecks(t *testing.T) {
	c := valid()
	c.ExpiresAt = now.Add(-10 * time.Second).Unix()
	v := check()
	v.Leeway = 30 * time.Second
	if _, err := Verify(sign(t, c), keys, v); err != nil {
		t.Fatalf("leeway not applied: %v", err)
	}
	// Empty issuer/audience skip those checks but never the signature or expiry.
	if _, err := Verify(sign(t, valid()), keys, Validation{Now: func() time.Time { return now }}); err != nil {
		t.Fatal(err)
	}
}

func TestAudienceEncoding(t *testing.T) {
	one, _ := json.Marshal(Audience{"a"})
	many, _ := json.Marshal(Audience{"a", "b"})
	if string(one) != `"a"` || string(many) != `["a","b"]` {
		t.Fatalf("got %s and %s", one, many)
	}
	var a Audience
	if err := json.Unmarshal([]byte(`["x","y"]`), &a); err != nil || !a.Contains("y") {
		t.Fatalf("array audience: %v %v", a, err)
	}
	if err := json.Unmarshal([]byte(`42`), &a); err == nil {
		t.Fatal("numeric audience accepted")
	}
}

func TestJWKS(t *testing.T) {
	set := JWKS{Keys: []JWK{PublicJWK("k1", &testKey.PublicKey)}}
	raw, _ := json.Marshal(set)
	var decoded JWKS
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(sign(t, valid()), decoded.KeyFunc(), check()); err != nil {
		t.Fatalf("token did not verify through JWKS round trip: %v", err)
	}
	if strings.Contains(string(raw), `"d"`) {
		t.Fatal("JWKS leaks private key material")
	}

	weak, _ := rsa.GenerateKey(rand.Reader, 1024)
	if _, err := PublicJWK("w", &weak.PublicKey).RSAPublicKey(); err == nil {
		t.Fatal("1024-bit key accepted")
	}
	for _, bad := range []JWK{{Kty: "EC", N: "AQAB", E: "AQAB"}, {Kty: "RSA", N: "!!", E: "AQAB"}, {Kty: "RSA", N: set.Keys[0].N, E: ""}, {Kty: "RSA", N: set.Keys[0].N, E: "Ag"}} {
		if _, err := bad.RSAPublicKey(); err == nil {
			t.Fatalf("invalid JWK accepted: %+v", bad)
		}
	}
	enc := JWK{Kty: "RSA", Use: "enc", Kid: "e1", N: set.Keys[0].N, E: set.Keys[0].E}
	if _, ok := (JWKS{Keys: []JWK{enc}}).KeyFunc()("e1", DefaultAlgorithm); ok {
		t.Fatal("encryption key offered for signature verification")
	}
}

// The amr claim survives Sign and Verify, and is left out of the token when
// there is nothing in it.
func TestAMRRoundTrips(t *testing.T) {
	c := valid()
	c.AMR, c.AuthTime = []string{"pwd", "otp", "mfa"}, now.Add(-time.Minute).Unix()
	got, err := Verify(sign(t, c), keys, check())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got.AMR, " ") != "pwd otp mfa" || got.AuthTime != c.AuthTime {
		t.Fatalf("amr %v, auth_time %d: not preserved", got.AMR, got.AuthTime)
	}
	for _, empty := range [][]string{nil, {}} {
		c := valid()
		c.AMR = empty
		parts := strings.Split(sign(t, c), ".")
		payload, err := b64.DecodeString(parts[1])
		if err != nil {
			t.Fatal(err)
		}
		var raw map[string]any
		if err := json.Unmarshal(payload, &raw); err != nil {
			t.Fatal(err)
		}
		if _, ok := raw["amr"]; ok {
			t.Fatalf("an empty amr (%#v) is in the token: %s", empty, payload)
		}
	}
}

func TestSignerRequiresKey(t *testing.T) {
	if _, err := (Signer{}).Sign(valid()); err == nil {
		t.Fatal("signed without a key")
	}
}

// FuzzVerify feeds arbitrary strings to the parser: it must never panic and
// never accept anything other than the one genuine token.
func FuzzVerify(f *testing.F) {
	good := sign(f, valid())
	f.Add(good)
	f.Add("a.b.c")
	f.Add("..")
	f.Add(strings.Replace(good, ".", "..", 1))
	f.Add(forge(map[string]any{"alg": "none"}, valid(), func(string) []byte { return nil }))
	f.Fuzz(func(t *testing.T, token string) {
		c, err := Verify(token, keys, check())
		if err == nil && token != good {
			t.Fatalf("accepted a token that was never issued: %q -> %+v", token, c)
		}
	})
}

func TestIsMachine(t *testing.T) {
	machine := func() Claims {
		return Claims{Issuer: "https://id.test", Subject: "app-1", Audience: Audience{"app-1"}, ClientID: "app-1",
			ExpiresAt: now.Add(time.Hour).Unix(), TenantID: "t1", TokenUse: UseAccess}
	}
	if c := machine(); !c.IsMachine() {
		t.Fatal("a client-credentials claim set is not reported as a machine token")
	}
	for name, change := range map[string]func(*Claims){
		"session":            func(c *Claims) { c.SessionID = "s1" },
		"subject_not_client": func(c *Claims) { c.Subject = "user-1" },
		"client_not_subject": func(c *Claims) { c.ClientID = "app-2" },
		"second_audience":    func(c *Claims) { c.Audience = Audience{"app-1", "app-2"} },
		"other_audience":     func(c *Claims) { c.Audience = Audience{"app-2"} },
		"no_audience":        func(c *Claims) { c.Audience = nil },
		"id_token":           func(c *Claims) { c.TokenUse = UseID },
		"no_token_use":       func(c *Claims) { c.TokenUse = "" },
		"empty_subject":      func(c *Claims) { c.Subject, c.ClientID, c.Audience = "", "", Audience{""} },
	} {
		c := machine()
		change(&c)
		if c.IsMachine() {
			t.Errorf("%s: reported as a machine token", name)
		}
	}
}

func TestScopeClaimRoundTrips(t *testing.T) {
	c := valid()
	c.Scope = "a b"
	got, err := Verify(sign(t, c), keys, check())
	if err != nil {
		t.Fatal(err)
	}
	if got.Scope != "a b" {
		t.Fatalf("scope = %q", got.Scope)
	}
	payload, err := b64.DecodeString(strings.Split(sign(t, valid()), ".")[1])
	if err != nil {
		t.Fatal(err)
	}
	var members map[string]any
	if err := json.Unmarshal(payload, &members); err != nil {
		t.Fatal(err)
	}
	if _, ok := members["scope"]; ok {
		t.Fatalf("a token without a scope has the member: %s", payload)
	}
}

// Go's base64 decoder skips CR and LF, so without a check of its own Verify
// would accept many texts for one token, and anything that knows a token by
// its text (a deny list, a cache) could be sidestepped.
func TestVerifyRejectsLineBreaks(t *testing.T) {
	good := sign(t, valid())
	parts := strings.Split(good, ".")
	// The same breaks in the header or the claims, signed with them in place.
	signed := func(header, claims string) string {
		input := header + "." + claims
		return input + "." + b64.EncodeToString(rs256(testKey)(input))
	}
	h := b64.EncodeToString([]byte(`{"alg":"RS256","kid":"k1"}`))
	if _, err := Verify(signed(h, parts[1]), keys, check()); err != nil {
		t.Fatal(err)
	}
	for _, br := range []string{"\n", "\r", "\r\n"} {
		for name, tok := range map[string]string{
			"after the token":      good + br,
			"inside the signature": good[:len(good)-5] + br + good[len(good)-5:],
			"starting a signature": parts[0] + "." + parts[1] + "." + br + parts[2],
			"inside the header":    signed(h[:4]+br+h[4:], parts[1]),
			"inside the claims":    signed(h, parts[1][:4]+br+parts[1][4:]),
		} {
			if _, err := Verify(tok, keys, check()); !errors.Is(err, ErrMalformed) {
				t.Errorf("%q %s: got %v, want ErrMalformed", br, name, err)
			}
		}
	}
}
