package chabi

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rabbicse/chabi/sdk/go/internal/fakechabi"
)

func mustVerifier(t *testing.T, config VerifierConfig) *Verifier {
	t.Helper()
	v, err := NewVerifier(config)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// verifierOf is a verifier for the fake's application.
func verifierOf(t *testing.T, c *fakechabi.Chabi) *Verifier {
	t.Helper()
	return mustVerifier(t, VerifierConfig{Issuer: c.Issuer, Audience: []string{c.ClientID}})
}

// signed is a token of the fake's key with changes to its header and its claims.
func signed(t *testing.T, c *fakechabi.Chabi, alg string, header, claims map[string]any) string {
	t.Helper()
	token, err := fakechabi.Sign(c.Key(), alg, header, c.AccessClaims(claims))
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func accepts(t *testing.T, what string, v *Verifier, token string) *Claims {
	t.Helper()
	claims, err := v.Verify(t.Context(), token)
	if err != nil {
		var e *Error
		errors.As(err, &e)
		t.Fatalf("%s: %v (%s)", what, err, e.Reason())
	}
	return claims
}

func refuses(t *testing.T, what string, v *Verifier, token, code, reason string) {
	t.Helper()
	claims, err := v.Verify(t.Context(), token)
	var e *Error
	if claims != nil || !errors.As(err, &e) {
		t.Errorf("%s: accepted, or not an *Error: %v", what, err)
		return
	}
	if !errors.Is(err, ErrToken) || e.Code != code || e.Status != 401 || e.Reason() != reason {
		t.Errorf("%s: got %v because of %q, want %s because of %q", what, err, e.Reason(), code, reason)
	}
}

func TestAValidAccessTokenVerifies(t *testing.T) {
	c := fakechabi.New(t)
	v := verifierOf(t, c)
	now := time.Now().Unix()
	token := signed(t, c, RS512, nil, map[string]any{
		"iat": now - 5, "nbf": now - 4, "exp": now + 60, "jti": "jti-1", "sid": "session-1", "extra": map[string]any{"a": 1},
	})
	got := accepts(t, "a full token", v, token)
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[1])
	if err != nil {
		t.Fatal(err)
	}
	want := &Claims{
		Issuer: c.Issuer, Subject: c.User.ID, Audience: []string{c.ClientID},
		ExpiresAt: time.Unix(now+60, 0), NotBefore: time.Unix(now-4, 0), IssuedAt: time.Unix(now-5, 0),
		ID: "jti-1", SessionID: "session-1", TenantID: "tenant-1", ClientID: c.ClientID, Email: c.User.Email,
		Roles: []string{"member"}, Permissions: []string{"notes:read"}, Fields: map[string]any{}, Raw: payload,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}

	// The application's own token has no session, user or permissions.
	own := accepts(t, "client credentials", v, signed(t, c, RS512, nil, map[string]any{
		"sub": c.ClientID, "sid": nil, "email": nil, "roles": nil, "permissions": nil, "nbf": nil, "iat": nil,
	}))
	if own.Subject != c.ClientID || own.SessionID != "" || own.Email != "" || len(own.Roles)+len(own.Permissions) != 0 || !own.NotBefore.IsZero() || !own.IssuedAt.IsZero() {
		t.Errorf("client credentials gave %+v", own)
	}
	for _, alg := range []string{RS256, RS384, RS512} {
		accepts(t, alg, v, signed(t, c, alg, nil, nil))
	}
	for _, typ := range []any{nil, "at+jwt", ""} {
		accepts(t, "a typ of any text", v, signed(t, c, RS512, map[string]any{"typ": typ}, nil))
	}
	accepts(t, "an audience that is a string", v, signed(t, c, RS512, nil, map[string]any{"aud": c.ClientID}))
	accepts(t, "several audiences in the token", v, signed(t, c, RS512, nil, map[string]any{"aud": []string{"other", c.ClientID}}))
	several := mustVerifier(t, VerifierConfig{Issuer: c.Issuer, Audience: []string{"other", c.ClientID}})
	accepts(t, "several audiences in the verifier", several, signed(t, c, RS512, nil, nil))
	accepts(t, "an iat in the future", v, signed(t, c, RS512, nil, map[string]any{"iat": now + 3600}))
}

func TestAVerifierIsRefusedWhenItCannotBeSafe(t *testing.T) {
	good := func() VerifierConfig {
		return VerifierConfig{Issuer: "https://id.example.com", Audience: []string{"app"}}
	}
	for name, change := range map[string]func(*VerifierConfig){
		"no issuer":                func(c *VerifierConfig) { c.Issuer = "" },
		"an issuer of slashes":     func(c *VerifierConfig) { c.Issuer = "//" },
		"no audience":              func(c *VerifierConfig) { c.Audience = nil },
		"an empty list":            func(c *VerifierConfig) { c.Audience = []string{} },
		"an empty audience":        func(c *VerifierConfig) { c.Audience = []string{"app", ""} },
		"none":                     func(c *VerifierConfig) { c.Algorithms = []string{RS256, "none"} },
		"HS256":                    func(c *VerifierConfig) { c.Algorithms = []string{"HS256"} },
		"another letter case":      func(c *VerifierConfig) { c.Algorithms = []string{"rs256"} },
		"no name":                  func(c *VerifierConfig) { c.Algorithms = []string{""} },
		"a list of no algorithms":  func(c *VerifierConfig) { c.Algorithms = []string{} },
		"a negative leeway":        func(c *VerifierConfig) { c.Leeway = -1 },
		"too much leeway":          func(c *VerifierConfig) { c.Leeway = 300*time.Second + 1 },
		"a negative time limit":    func(c *VerifierConfig) { c.Timeout = -1 },
		"a negative TTL":           func(c *VerifierConfig) { c.CacheTTL = -1 },
		"plain http":               func(c *VerifierConfig) { c.Issuer = "http://id.example.com" },
		"keys over plain http":     func(c *VerifierConfig) { c.JWKSURL = "http://id.example.com/keys" },
		"an issuer that is no URL": func(c *VerifierConfig) { c.Issuer = "chabi" },
	} {
		config := good()
		change(&config)
		if v, err := NewVerifier(config); err == nil || v != nil {
			t.Errorf("%s was accepted", name)
		}
	}
	for name, change := range map[string]func(*VerifierConfig){
		"the usual":                     func(*VerifierConfig) {},
		"the most leeway":               func(c *VerifierConfig) { c.Leeway = 300 * time.Second },
		"plain http that is allowed":    func(c *VerifierConfig) { c.Issuer, c.AllowInsecureHTTP = "http://id.example.com", true },
		"an issuer that is only a name": func(c *VerifierConfig) { c.Issuer, c.JWKSURL = "chabi", "https://id.example.com/keys" },
	} {
		config := good()
		change(&config)
		if _, err := NewVerifier(config); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	// What the application does with its slices afterwards changes nothing.
	c := fakechabi.New(t)
	audience, algorithms := []string{c.ClientID}, []string{RS512}
	v := mustVerifier(t, VerifierConfig{Issuer: c.Issuer + "//", Audience: audience, Algorithms: algorithms})
	audience[0], algorithms[0] = "other", RS256
	accepts(t, "after the slices changed", v, signed(t, c, RS512, nil, nil))
	refuses(t, "RS256 after the slices changed", v, signed(t, c, RS256, nil, nil), CodeInvalidToken, "algorithm")
	refuses(t, "another audience after the slices changed", v, signed(t, c, RS512, nil, map[string]any{"aud": "other"}), CodeInvalidToken, "aud")
	if seen := c.Requests(); len(seen) != 1 || seen[0].URI != fakechabi.JWKS {
		t.Errorf("the keys were fetched as %+v", seen)
	}
}

func TestOnlyTheThreeRSAAlgorithmsAreAccepted(t *testing.T) {
	c := fakechabi.New(t)
	v := verifierOf(t, c)
	key := c.Key()
	b64 := base64.RawURLEncoding
	// forge is a token signed for real, by the algorithm its header names.
	forge := func(alg, kid string, sign func(input []byte) []byte) string {
		header, _ := json.Marshal(map[string]any{"alg": alg, "typ": "JWT", "kid": kid})
		payload, _ := json.Marshal(c.AccessClaims(nil))
		input := b64.EncodeToString(header) + "." + b64.EncodeToString(payload)
		return input + "." + b64.EncodeToString(sign([]byte(input)))
	}
	der, err := x509.MarshalPKIXPublicKey(&key.Private.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	public := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	hs256 := func(input []byte) []byte {
		mac := hmac.New(sha256.New, public)
		mac.Write(input)
		return mac.Sum(nil)
	}
	ps256 := func(input []byte) []byte {
		sum := sha256.Sum256(input)
		signature, err := rsa.SignPSS(rand.Reader, key.Private, crypto.SHA256, sum[:], nil)
		if err != nil {
			t.Fatal(err)
		}
		return signature
	}
	es256 := func(input []byte) []byte {
		private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(input)
		signature, err := ecdsa.SignASN1(rand.Reader, private, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		return signature
	}
	for _, kid := range []string{key.ID, fakechabi.PublishedID(key.ID, RS512), ""} {
		for name, token := range map[string]string{
			"none": forge("none", kid, func([]byte) []byte { return []byte("x") }), "HS256": forge("HS256", kid, hs256),
			"PS256": forge("PS256", kid, ps256), "ES256": forge("ES256", kid, es256), "rs256": forge("rs256", kid, hs256), "no name": forge("", kid, hs256),
		} {
			refuses(t, name, v, token, CodeInvalidToken, "algorithm")
		}
	}
	none := forge("none", key.ID, func([]byte) []byte { return nil })
	refuses(t, "none without a signature", v, none, CodeInvalidToken, "malformed")

	limited := mustVerifier(t, VerifierConfig{Issuer: c.Issuer, Audience: []string{c.ClientID}, Algorithms: []string{RS512}})
	refuses(t, "RS256 where only RS512 is accepted", limited, signed(t, c, RS256, nil, nil), CodeInvalidToken, "algorithm")
	if n := c.JWKSFetches(); n != 0 {
		t.Errorf("%d fetches of the key set, want none", n)
	}
	accepts(t, "RS512", limited, signed(t, c, RS512, nil, nil))
}

// The half about the cache is in keycache_test.go.
func TestAKeyVerifiesOnlyTheAlgorithmItIsPublishedFor_Verifier(t *testing.T) {
	c := fakechabi.New(t)
	v := verifierOf(t, c)
	// The key is published for RS512 under this ID, and signs RS256 all the same.
	refuses(t, "a key of another algorithm", v, signed(t, c, RS256, map[string]any{"kid": fakechabi.PublishedID(c.Key().ID, RS512)}, nil), CodeInvalidToken, "unknown key")
	refuses(t, "an unknown key", v, signed(t, c, RS512, map[string]any{"kid": "other"}, nil), CodeInvalidToken, "unknown key")
	fetches := c.JWKSFetches()
	refuses(t, "no key ID", v, signed(t, c, RS512, map[string]any{"kid": nil}, nil), CodeInvalidToken, "kid")
	refuses(t, "an empty key ID", v, signed(t, c, RS512, map[string]any{"kid": ""}, nil), CodeInvalidToken, "kid")
	refuses(t, "a key ID that is a number", v, signed(t, c, RS512, map[string]any{"kid": 1}, nil), CodeInvalidToken, "malformed")
	if c.JWKSFetches() != fetches {
		t.Error("a token without a key ID caused a fetch")
	}
	// Another key under the ID of a published one.
	stranger := &fakechabi.Key{ID: c.Key().ID, Private: fakechabi.RSAKey(t, 2048, 7)}
	token, err := fakechabi.Sign(stranger, RS512, nil, c.AccessClaims(nil))
	if err != nil {
		t.Fatal(err)
	}
	refuses(t, "a stranger's signature", v, token, CodeInvalidToken, "signature")
}

func TestATokenOfAnotherIssuerIsRefused(t *testing.T) {
	c := fakechabi.New(t)
	v := verifierOf(t, c)
	for name, issuer := range map[string]any{
		"a slash at the end": c.Issuer + "/", "a longer one": c.Issuer + ".example.com", "a shorter one": c.Issuer[:len(c.Issuer)-1],
		"another host": "https://id.example.com", "other letters": strings.ToUpper(c.Issuer), "an empty one": "", "none": nil,
	} {
		refuses(t, name, v, signed(t, c, RS512, nil, map[string]any{"iss": issuer}), CodeInvalidToken, "iss")
	}
}

func TestATokenForAnotherApplicationIsRefused(t *testing.T) {
	c := fakechabi.New(t)
	v := verifierOf(t, c)
	for name, audience := range map[string]any{
		"another": "other", "others": []string{"other", c.ClientID + "2"}, "a prefix": c.ClientID[:3], "an empty one": "", "an empty list": []string{}, "none": nil,
		"other letters": strings.ToUpper(c.ClientID),
	} {
		refuses(t, name, v, signed(t, c, RS512, nil, map[string]any{"aud": audience}), CodeInvalidToken, "aud")
	}
}

func TestAnIDTokenIsNotAnAccessToken(t *testing.T) {
	c := fakechabi.New(t)
	v := verifierOf(t, c)
	refuses(t, "an ID token", v, c.SignIDToken(nil), CodeInvalidToken, "token_use")
	for name, use := range map[string]any{"id": "id", "none": nil, "refresh": "refresh", "an empty one": "", "other letters": "Access"} {
		refuses(t, name, v, signed(t, c, RS512, nil, map[string]any{"token_use": use}), CodeInvalidToken, "token_use")
	}
}

func TestATokenBoundToAKeyIsRefused(t *testing.T) {
	c := fakechabi.New(t)
	v := verifierOf(t, c)
	accepts(t, "a token without cnf", v, signed(t, c, RS512, nil, nil))
	bound := map[string]any{"jkt": "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"}
	for name, cnf := range map[string]any{
		"a key": bound, "null": json.RawMessage("null"), "no key": map[string]any{}, "an empty key": map[string]any{"jkt": ""},
		"a null key": map[string]any{"jkt": nil}, "a binding of another kind": map[string]any{"x5t#S256": "x"},
	} {
		refuses(t, name, v, signed(t, c, RS512, nil, map[string]any{"cnf": cnf}), CodeInvalidToken, "cnf")
	}
	for _, cnf := range []any{"x", 7, false, []any{}, map[string]any{"jkt": 7}} {
		refuses(t, "a cnf of the wrong type", v, signed(t, c, RS512, nil, map[string]any{"cnf": cnf}), CodeInvalidToken, "malformed")
	}
	// A refresh would give another token that is refused here.
	refuses(t, "an expired one", v, signed(t, c, RS512, nil, map[string]any{"cnf": bound, "exp": time.Now().Unix() - 60, "nbf": nil}), CodeInvalidToken, "cnf")
	refuses(t, "an ID token", v, c.SignIDToken(map[string]any{"cnf": bound}), CodeInvalidToken, "token_use")

	token := signed(t, c, RS512, nil, map[string]any{"cnf": bound})
	h := v.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("the handler ran") }))
	for authorization, code := range map[string]string{"Bearer " + token: CodeInvalidToken, "DPoP " + token: CodeMissingToken} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Authorization", authorization)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 401 || !strings.Contains(w.Body.String(), `"`+code+`"`) {
			t.Errorf("%.6s: got %d %s, want 401 %s", authorization, w.Code, w.Body, code)
		}
	}
}

func TestExpiryAndNotBeforeAreEnforced(t *testing.T) {
	c := fakechabi.New(t)
	now := time.Now().Truncate(time.Second)
	at := func(leeway time.Duration) *Verifier {
		return mustVerifier(t, VerifierConfig{Issuer: c.Issuer, Audience: []string{c.ClientID}, Leeway: leeway, Now: func() time.Time { return now }})
	}
	token := func(claim string, offset int64) string {
		return signed(t, c, RS512, nil, map[string]any{"exp": now.Unix() + 600, "nbf": nil, claim: now.Unix() + offset})
	}
	for _, leeway := range []int64{0, 30, 300} {
		v := at(time.Duration(leeway) * time.Second)
		accepts(t, "a second before the end", v, token("exp", 1-leeway))
		refuses(t, "the end", v, token("exp", -leeway), CodeTokenExpired, "exp")
		refuses(t, "a second past", v, token("exp", -leeway-1), CodeTokenExpired, "exp")
		accepts(t, "the start", v, token("nbf", leeway))
		refuses(t, "a second before the start", v, token("nbf", leeway+1), CodeInvalidToken, "nbf")
	}
	v := at(0)
	refuses(t, "an exp of 0", v, signed(t, c, RS512, nil, map[string]any{"exp": 0, "nbf": nil}), CodeTokenExpired, "exp")
	refuses(t, "no exp", v, signed(t, c, RS512, nil, map[string]any{"exp": nil}), CodeInvalidToken, "exp")
	refuses(t, "an exp of null", v, signed(t, c, RS512, nil, map[string]any{"exp": json.RawMessage("null")}), CodeInvalidToken, "exp")
	refuses(t, "no sub", v, signed(t, c, RS512, nil, map[string]any{"sub": nil, "nbf": nil}), CodeInvalidToken, "sub")
	refuses(t, "an empty sub", v, signed(t, c, RS512, nil, map[string]any{"sub": "", "nbf": nil}), CodeInvalidToken, "sub")

	// Not one that has merely expired: it is for somebody else or not signed.
	expired := token("exp", -1)
	refuses(t, "expired, with another signature", v, expired[:strings.LastIndex(expired, ".")+1]+strings.Repeat("A", 342), CodeInvalidToken, "signature")
	// Expired is said only of a token that was good: a refresh would not help the others.
	expiredWith := func(claim string, value any) string {
		return signed(t, c, RS512, nil, map[string]any{"exp": now.Unix() - 1, "nbf": nil, claim: value})
	}
	refuses(t, "an expired token that was good", v, expiredWith("nbf", now.Unix()-600), CodeTokenExpired, "exp")
	refuses(t, "an expired token of another issuer", v, expiredWith("iss", "https://id.example.com"), CodeInvalidToken, "iss")
	refuses(t, "an expired token for another application", v, expiredWith("aud", "other"), CodeInvalidToken, "aud")
	refuses(t, "an expired token with no user", v, expiredWith("sub", nil), CodeInvalidToken, "sub")
	refuses(t, "an expired ID token", v, c.SignIDToken(map[string]any{"exp": now.Unix() - 1}), CodeInvalidToken, "token_use")
	refuses(t, "an expired token that has not begun", v, expiredWith("nbf", now.Unix()+600), CodeInvalidToken, "nbf")
	refuses(t, "an ID token that has not begun", v, c.SignIDToken(map[string]any{"nbf": now.Unix() + 600}), CodeInvalidToken, "token_use")
}

func TestTamperedTokensAreRefused(t *testing.T) {
	c := fakechabi.New(t)
	v := verifierOf(t, c)
	token := signed(t, c, RS512, nil, nil)
	accepts(t, "the token", v, token)
	parts := strings.Split(token, ".")
	join := func(parts ...string) string { return strings.Join(parts, ".") }

	flipped := []byte(parts[2])
	flipped[10] = map[bool]byte{true: 'B', false: 'A'}[flipped[10] == 'A']
	refuses(t, "a flipped character", v, join(parts[0], parts[1], string(flipped)), CodeInvalidToken, "signature")
	claims, _ := json.Marshal(c.AccessClaims(map[string]any{"permissions": []string{"admin"}}))
	refuses(t, "a new payload", v, join(parts[0], base64.RawURLEncoding.EncodeToString(claims), parts[2]), CodeInvalidToken, "signature")
	// 256 bytes are 342 characters, and the last one has four bits that no byte uses. A
	// decoder that is not strict ignores them.
	last := strings.IndexByte(base64URLAlphabet, parts[2][len(parts[2])-1])
	loose := parts[2][:len(parts[2])-1] + string(base64URLAlphabet[last|1])
	if a, err := base64.RawURLEncoding.DecodeString(loose); err != nil || last&15 != 0 {
		t.Fatalf("%d bytes, %v", len(a), err)
	}
	refuses(t, "bits that no byte uses", v, join(parts[0], parts[1], loose), CodeInvalidToken, "malformed")

	for name, bad := range map[string]string{
		"no signature": join(parts[0], parts[1], ""), "no payload": join(parts[0], "", parts[2]), "no header": join("", parts[1], parts[2]),
		"two parts": join(parts[0], parts[1]), "four parts": token + ".x", "one part": "x", "dots": "..", "a scheme": "Bearer " + token,
		"padding": token + "==", "a header that is no JSON": join("eHh4", parts[1], parts[2]), "a header that is a list": join("W10", parts[1], parts[2]),
	} {
		refuses(t, name, v, bad, CodeInvalidToken, "malformed")
	}
	// encoding/base64 skips line breaks, also when it is strict.
	for i := range parts {
		for _, inside := range []string{"\n", "\r", "\r\n", " ", "=", "+", "/", "\x00", "\u00e9"} {
			for _, at := range []int{0, 5, len(parts[i])} {
				changed := slices.Clone(parts)
				changed[i] = parts[i][:at] + inside + parts[i][at:]
				refuses(t, "a character that is none of the alphabet", v, join(changed...), CodeInvalidToken, "malformed")
			}
		}
	}
}

const base64URLAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

func TestWronglyTypedClaimsAreRefused(t *testing.T) {
	c := fakechabi.New(t)
	v := verifierOf(t, c)
	for claim, values := range map[string][]any{
		"exp": {"9999999999", 9999999999.5, true}, "nbf": {"1"}, "iat": {"1"}, "sub": {7}, "iss": {7}, "token_use": {[]string{"access"}},
		"aud": {map[string]any{c.ClientID: true}, 7, []any{c.ClientID, 7}}, "roles": {[]any{"member", 7}, "member"}, "permissions": {"notes:read", map[string]any{}},
		"sid": {7}, "tid": {7}, "client_id": {7}, "email": {7}, "jti": {7}, "fields": {"MARKER", 7, []any{"badge"}, true},
	} {
		for _, value := range values {
			refuses(t, claim, v, signed(t, c, RS512, nil, map[string]any{claim: value}), CodeInvalidToken, "malformed")
		}
	}
	refuses(t, "typ", v, signed(t, c, RS512, map[string]any{"typ": 7}, nil), CodeInvalidToken, "malformed")
	refuses(t, "alg", v, signed(t, c, RS512, map[string]any{"alg": 7}, nil), CodeInvalidToken, "malformed")
}

func TestAnOversizedTokenIsRefusedUnparsed(t *testing.T) {
	c := fakechabi.New(t)
	v := verifierOf(t, c)
	refuses(t, "no token", v, "", CodeInvalidToken, "size")
	// It is not a token at all, and that is not what is said: nobody looked.
	refuses(t, "one byte over the limit", v, strings.Repeat("!", 16*1024+1), CodeInvalidToken, "size")
	refuses(t, "the limit", v, strings.Repeat("!", 16*1024), CodeInvalidToken, "malformed")
	refuses(t, "a good token that is too long", v, signed(t, c, RS512, nil, map[string]any{"extra": strings.Repeat("x", 16*1024)}), CodeInvalidToken, "size")
	if c.JWKSFetches() != 0 {
		t.Error("the key set was fetched")
	}
}

func TestTheCallerIsNotToldWhyATokenWasRefused(t *testing.T) {
	c := fakechabi.New(t)
	v := verifierOf(t, c)
	good := signed(t, c, RS512, nil, nil)
	change := func(claim string, value any) string { return signed(t, c, RS512, nil, map[string]any{claim: value}) }
	for reason, token := range map[string]string{
		"size": "", "malformed": "x", "algorithm": signed(t, c, RS512, map[string]any{"alg": "none"}, nil), "kid": signed(t, c, RS512, map[string]any{"kid": ""}, nil),
		"unknown key": signed(t, c, RS512, map[string]any{"kid": "other"}, nil), "signature": good[:strings.LastIndex(good, ".")+1] + strings.Repeat("A", 342),
		"iss": change("iss", "other"), "aud": change("aud", "other"), "sub": change("sub", nil), "exp": change("exp", nil),
		"nbf": change("nbf", time.Now().Unix()+600), "token_use": change("token_use", "id"),
		"cnf": change("cnf", map[string]any{"jkt": "x"}),
	} {
		refuses(t, reason, v, token, CodeInvalidToken, reason)
		_, err := v.Verify(t.Context(), token)
		if err == nil {
			continue // reported above
		}
		if got, want := err.Error(), "chabi: 401 invalid_token: the access token was not accepted"; got != want {
			t.Errorf("%s: the error says %q", reason, got)
		}
		if errors.Unwrap(err) != nil {
			t.Errorf("%s: the error wraps %v", reason, errors.Unwrap(err))
		}
		if token != "" && token != "x" {
			noMarkerIn(t, err, token)
		}
	}
}

// The half about the cache is in keycache_test.go.
func TestAnOutageDoesNotTurnValidTokensIntoInvalidOnes_Verifier(t *testing.T) {
	fake := fakechabi.New(t)
	signedWith := func(kid string) string {
		return signed(t, fake, RS512, map[string]any{"kid": kid}, map[string]any{"iss": "https://id.example.com", "exp": int64(4_000_000_000), "nbf": nil})
	}
	known, rotated := signedWith("known"), signedWith("rotated")
	set := func(kids ...string) roundTrip {
		var entries []map[string]any
		for _, kid := range kids {
			entries = append(entries, entry(fake.Key().Private, kid, RS512, nil))
		}
		return answerWith(200, keySetOf(t, entries...))
	}
	outage := func(t *testing.T, v *Verifier, ctx context.Context, token string, cause error) {
		t.Helper()
		claims, err := v.Verify(ctx, token)
		e := failed(t, err, ErrKeysUnavailable, CodeIdentityUnavailable)
		if claims != nil || errors.Is(err, ErrToken) || e.Status != 503 || errors.Unwrap(err) != cause {
			t.Errorf("got %v because of %v", err, errors.Unwrap(err))
		}
	}
	synctest.Test(t, func(t *testing.T) {
		server := &jwksServer{answer: failing}
		v := mustVerifier(t, VerifierConfig{Issuer: "https://id.example.com", Audience: []string{fake.ClientID}, HTTPClient: &http.Client{Transport: server}})
		outage(t, v, t.Context(), known, syscall.ECONNREFUSED)
		// What needs no key is still a verdict.
		refuses(t, "malformed", v, "x", CodeInvalidToken, "malformed")
		fetches := server.fetches // none is running
		unsigned, signature := known[:strings.LastIndex(known, ".")+1], known[strings.LastIndex(known, ".")+1:]
		last := strings.IndexByte(base64URLAlphabet, signature[len(signature)-1])
		refuses(t, "no signature", v, unsigned, CodeInvalidToken, "malformed")
		refuses(t, "a signature of an impossible length", v, unsigned+"A", CodeInvalidToken, "malformed")
		refuses(t, "a signature with bits that no byte uses", v, known[:len(known)-1]+string(base64URLAlphabet[last|1]), CodeInvalidToken, "malformed")
		refuses(t, "a signature shorter than any key", v, unsigned+signature[:340], CodeInvalidToken, "signature")
		refuses(t, "a payload of an impossible length", v, strings.Split(known, ".")[0]+".A."+signature, CodeInvalidToken, "malformed")
		for _, payload := range []string{"not-json", "", " ", "[]", "null", " null", "7", `"x"`, `{"exp":`, `{} {}`, `{"exp":"soon"}`, `{"iss":7}`, `{"roles":"admin"}`} {
			token := strings.Split(known, ".")[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." + signature
			refuses(t, "the payload "+payload, v, token, CodeInvalidToken, "malformed")
		}
		server.fetched(t, fetches)

		server.becomes(set("known"))
		accepts(t, "after the outage", v, known)
		server.becomes(failing)
		time.Sleep(6 * time.Minute)
		accepts(t, "a known key in an outage", v, known)
		outage(t, v, t.Context(), rotated, syscall.ECONNREFUSED)

		server.becomes(stalled)
		time.Sleep(time.Minute)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		outage(t, v, ctx, rotated, context.DeadlineExceeded)
		time.Sleep(defaultKeysTimeout)

		server.becomes(set("known", "rotated"))
		time.Sleep(time.Minute)
		accepts(t, "the new key", v, rotated)
	})
}
