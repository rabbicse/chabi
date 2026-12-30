package social_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/social"
	"github.com/rabbicse/chabi/src/internal/social/socialtest"
)

const (
	oidcRedirect = "https://app.example.com/cb"
	oidcVerifier = "verifier-0123456789-0123456789-0123456789-abc"
	oidcNonce    = "chn_nonce"
)

var oidcAlice = socialtest.OIDCUser{Sub: "sub-1", Email: "alice@example.com", Name: "Alice", EmailVerified: true}

// oidcEnv is a fake provider whose clock is the test's.
type oidcEnv struct {
	t   *testing.T
	f   *socialtest.OIDCFake
	c   *social.Client
	p   social.OIDCProvider
	now *time.Time
}

func newOIDCEnv(t *testing.T) *oidcEnv {
	t.Helper()
	f, c, now := newOIDC(t)
	f.Now = func() time.Time { return *now }
	return &oidcEnv{t: t, f: f, c: c, now: now, p: social.OIDCProvider{
		Issuer: f.Issuer, ClientID: "client-1", ClientSecret: socialtest.DefaultClientSecret,
		Scopes: []string{"openid", "email", "profile"},
	}}
}

func challengeOf(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// code starts a sign-in and lets u consent.
func (e *oidcEnv) code(u socialtest.OIDCUser) string {
	e.t.Helper()
	at, err := e.c.OIDCAuthorizationURL(context.Background(), e.p, oidcRedirect, "st", challengeOf(oidcVerifier), oidcNonce, *e.now)
	if err != nil {
		e.t.Fatal(err)
	}
	code, _ := e.f.Consent(at, u)
	if code == "" {
		e.t.Fatalf("the fake refused %s", at)
	}
	return code
}

func (e *oidcEnv) exchange(code string) (*social.Identity, error) {
	return e.c.OIDCExchange(context.Background(), e.p, code, oidcRedirect, oidcVerifier, oidcNonce, *e.now)
}

func (e *oidcEnv) signIn(u socialtest.OIDCUser) (*social.Identity, error) {
	e.t.Helper()
	return e.exchange(e.code(u))
}

// ok signs u in and fails the test if that does not work.
func (e *oidcEnv) ok(u socialtest.OIDCUser) social.Identity {
	e.t.Helper()
	id, err := e.signIn(u)
	if err != nil {
		e.t.Fatal(err)
	}
	return *id
}

// refused requires a *Failure with reason and no identity.
func (e *oidcEnv) refused(id *social.Identity, err error, reason string) {
	e.t.Helper()
	if id != nil {
		e.t.Fatalf("got identity %+v, want reason %q", id, reason)
	}
	wantDiscoveryFailure(e.t, err, reason)
}

func TestOIDCAuthorizationURL(t *testing.T) {
	e := newOIDCEnv(t)
	e.p.Scopes = []string{"openid", "email", "groups"}
	build := func() (string, url.Values) {
		t.Helper()
		at, err := e.c.OIDCAuthorizationURL(context.Background(), e.p, oidcRedirect, "st", "ch", "no", *e.now)
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(at)
		if err != nil {
			t.Fatal(err)
		}
		return u.Scheme + "://" + u.Host + u.Path, u.Query()
	}
	want := url.Values{
		"response_type": {"code"}, "client_id": {"client-1"}, "redirect_uri": {oidcRedirect},
		"scope": {"openid email groups"}, "state": {"st"}, "nonce": {"no"},
		"code_challenge": {"ch"}, "code_challenge_method": {"S256"},
	}
	at, q := build()
	if at != e.f.Issuer+"/auth" || q.Encode() != want.Encode() {
		t.Fatalf("url = %s?%s", at, q.Encode())
	}

	e.f.TamperDiscovery = func(doc map[string]any) { doc["authorization_endpoint"] = e.f.Issuer + "/auth?prompt=login" }
	*e.now = t0.Add(time.Hour)
	want.Set("prompt", "login")
	if at, q = build(); at != e.f.Issuer+"/auth" || q.Encode() != want.Encode() {
		t.Fatalf("url = %s?%s", at, q.Encode())
	}

	e.p.ClientID = ""
	_, err := e.c.OIDCAuthorizationURL(context.Background(), e.p, oidcRedirect, "st", "ch", "no", *e.now)
	wantDiscoveryFailure(t, err, "client_not_configured")
}

func TestOIDCExchange(t *testing.T) {
	e := newOIDCEnv(t)
	want := social.Identity{Subject: "sub-1", Email: "alice@example.com", Name: "Alice", EmailVerified: true}
	if got := e.ok(oidcAlice); got != want {
		t.Fatalf("identity = %+v", got)
	}

	e.p.EmailClaim, e.p.NameClaim = "upn", "display"
	mapped := oidcAlice
	mapped.Extra = map[string]any{"upn": "upn@example.com", "display": "Shown"}
	if got := e.ok(mapped); got.Email != "upn@example.com" || got.Name != "Shown" {
		t.Fatalf("identity = %+v", got)
	}
	// A missing name, or one that is not a string, is no name.
	for _, name := range []any{nil, 7, []string{"a"}} {
		u := oidcAlice
		u.Extra = map[string]any{"upn": "upn@example.com", "display": name}
		if got := e.ok(u); got.Name != "" {
			t.Fatalf("name %v gave %q", name, got.Name)
		}
	}

	for _, p := range []func(*social.OIDCProvider){
		func(p *social.OIDCProvider) { p.ClientID = "" },
		func(p *social.OIDCProvider) { p.ClientSecret = "" },
	} {
		e := newOIDCEnv(t)
		p(&e.p)
		id, err := e.exchange("code")
		e.refused(id, err, "client_not_configured")
		if n := e.f.Hits("discovery"); n != 0 {
			t.Fatalf("an unconfigured client asked the provider %d times", n)
		}
	}
}

// Claims that Chabi's own tokens give a type to may be anything at another
// provider, and a member that differs only in case is another member.
func TestOIDCForeignClaims(t *testing.T) {
	e := newOIDCEnv(t)
	u := oidcAlice
	u.Extra = map[string]any{
		"roles": "admin", "amr": "pwd", "auth_time": 1.5, "scope": []string{"a"},
		"SUB": "someone-else", "Sub": "someone-else", "Email": "evil@example.com", "Email_Verified": false,
	}
	want := social.Identity{Subject: "sub-1", Email: "alice@example.com", Name: "Alice", EmailVerified: true}
	if got := e.ok(u); got != want {
		t.Fatalf("identity = %+v", got)
	}
	u = oidcAlice
	u.Sub = ""
	u.Extra = map[string]any{"SUB": "someone-else"}
	id, err := e.signIn(u)
	e.refused(id, err, "id_token_claims")
}

func TestOIDCTokenEndpointAuthentication(t *testing.T) {
	const basic, post = "client_secret_basic", "client_secret_post"
	const secret = "s:e%c r+t"
	for name, tc := range map[string]struct {
		methods []string
		inBasic bool
	}{
		"none listed": {nil, true},
		"basic":       {[]string{basic}, true},
		"both":        {[]string{post, basic}, true},
		"post":        {[]string{post}, false},
	} {
		t.Run(name, func(t *testing.T) {
			e := newOIDCEnv(t)
			e.f.AuthMethods, e.f.ClientSecret, e.p.ClientSecret = tc.methods, secret, secret
			e.ok(oidcAlice)
			reqs := e.f.TokenRequests()
			if len(reqs) != 1 {
				t.Fatalf("token requests = %d", len(reqs))
			}
			r := reqs[0]
			if tc.inBasic {
				if !r.Basic || r.BasicID != "client-1" || r.BasicSecret != secret || r.Form.Has("client_secret") || r.Form.Has("client_id") {
					t.Fatalf("request = %+v", r)
				}
			} else if r.Basic || r.Form.Get("client_id") != "client-1" || r.Form.Get("client_secret") != secret {
				t.Fatalf("request = %+v", r)
			}
		})
	}
	t.Run("neither", func(t *testing.T) {
		e := newOIDCEnv(t)
		e.f.AuthMethods = []string{"private_key_jwt"}
		id, err := e.signIn(oidcAlice)
		e.refused(id, err, "provider_auth_method")
		if n := e.f.Hits("token"); n != 0 {
			t.Fatalf("the token endpoint was asked %d times", n)
		}
	})
}

func TestOIDCExchangeSendsVerifier(t *testing.T) {
	e := newOIDCEnv(t)
	code := e.code(oidcAlice)
	if _, err := e.exchange(code); err != nil {
		t.Fatal(err)
	}
	form := e.f.TokenRequests()[0].Form
	for k, want := range map[string]string{
		"grant_type": "authorization_code", "code": code, "redirect_uri": oidcRedirect, "code_verifier": oidcVerifier,
	} {
		if got := form.Get(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	code = e.code(oidcAlice)
	id, err := e.c.OIDCExchange(context.Background(), e.p, code, oidcRedirect, strings.Repeat("w", 43), oidcNonce, *e.now)
	e.refused(id, err, "provider_status")
}

func TestOIDCTokenResponse(t *testing.T) {
	for _, body := range []string{"<html>", "null", "{}", `{"id_token":""}`, `{"id_token":7}`, `{"access_token":"a"}`} {
		e := newOIDCEnv(t)
		e.f.TokenBody = body
		id, err := e.signIn(oidcAlice)
		e.refused(id, err, "provider_response")
	}
}

func TestOIDCIDTokenRules(t *testing.T) {
	at := func(d time.Duration) int64 { return t0.Add(d).Unix() }
	header := func(k string, v any) func(h, c map[string]any) {
		return func(h, _ map[string]any) { h[k] = v }
	}
	claim := func(k string, v any) func(h, c map[string]any) {
		return func(_, c map[string]any) { c[k] = v }
	}
	without := func(k string) func(h, c map[string]any) {
		return func(_, c map[string]any) { delete(c, k) }
	}
	slashed := func(_, c map[string]any) { c["iss"] = c["iss"].(string) + "/" }
	cases := []struct {
		name   string
		tamper func(header, claims map[string]any)
		reason string // "": accepted
	}{
		{"untouched", nil, ""},
		{"alg none", header("alg", "none"), "id_token_algorithm"},
		{"alg HS256", header("alg", "HS256"), "id_token_algorithm"},
		{"alg ES256", header("alg", "ES256"), "id_token_algorithm"},
		{"alg in lower case", header("alg", "rs256"), "id_token_algorithm"},
		{"alg not the key's", header("alg", "RS512"), "id_token_unknown_key"},
		{"bad signature", header(socialtest.BadSignature, true), "id_token_signature"},
		{"unknown kid", header("kid", "nope"), "id_token_unknown_key"},
		{"iss other", claim("iss", "https://evil.example"), "id_token_issuer"},
		{"iss trailing slash", slashed, "id_token_issuer"},
		{"iss missing", without("iss"), "id_token_issuer"},
		{"iss not a string", claim("iss", 7), "id_token_issuer"},
		{"aud other", claim("aud", "other"), "id_token_audience"},
		{"aud two", claim("aud", []string{"client-1", "other"}), "id_token_audience"},
		{"aud empty list", claim("aud", []string{}), "id_token_audience"},
		{"aud missing", without("aud"), "id_token_audience"},
		{"aud one in a list", claim("aud", []string{"client-1"}), ""},
		{"azp other", claim("azp", "other"), "id_token_azp"},
		{"azp empty", claim("azp", ""), "id_token_azp"},
		{"azp not a string", claim("azp", 7), "id_token_azp"},
		{"azp ours", claim("azp", "client-1"), ""},
		{"exp past", claim("exp", at(-2*time.Minute)), "id_token_expired"},
		{"exp just past", claim("exp", at(-30*time.Second)), ""},
		{"exp missing", without("exp"), "id_token_expired"},
		{"exp a string", claim("exp", "9999999999"), "id_token_malformed"},
		{"nbf ahead", claim("nbf", at(10*time.Minute)), "id_token_not_yet_valid"},
		{"nbf within skew", claim("nbf", at(30*time.Second)), ""},
		{"iat missing", without("iat"), "id_token_iat"},
		{"iat old", claim("iat", at(-6*time.Minute)), "id_token_iat"},
		{"iat ahead", claim("iat", at(2*time.Minute)), "id_token_iat"},
		{"iat a string", claim("iat", "1"), "id_token_iat"},
		{"nonce missing", without("nonce"), "nonce_mismatch"},
		{"nonce other", claim("nonce", "chn_other"), "nonce_mismatch"},
		{"sub empty", claim("sub", ""), "id_token_claims"},
		{"sub missing", without("sub"), "id_token_claims"},
		{"sub a number", claim("sub", 7), "id_token_claims"},
		{"sub 256 bytes", claim("sub", strings.Repeat("s", 256)), "id_token_claims"},
		{"sub 255 bytes", claim("sub", strings.Repeat("s", 255)), ""},
		{"sub with NUL", claim("sub", "a\x00"), "id_token_claims"},
		{"sub with a newline", claim("sub", "a\nb"), "id_token_claims"},
		{"sub with DEL", claim("sub", "a\x7f"), "id_token_claims"},
		{"sub with a C1 control", claim("sub", "a\u0085"), "id_token_claims"},
		{"sub with U+FFFD", claim("sub", "a\ufffd"), "id_token_claims"},
		{"sub invalid UTF-8", claim("sub", json.RawMessage("\"a\xff\"")), "id_token_claims"},
		{"sub lone surrogate", claim("sub", json.RawMessage(`"a\ud800"`)), "id_token_claims"},
		{"sub not ASCII", claim("sub", "zo\u00eb"), ""},
		{"email missing", without("email"), "id_token_claims"},
		{"email a number", claim("email", 123), "id_token_claims"},
		{"email empty", claim("email", ""), "id_token_claims"},
		{"email null", func(_, c map[string]any) { c["email"] = nil }, "id_token_claims"},
		{"too large", claim("padding", strings.Repeat("p", 17000)), "id_token_malformed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newOIDCEnv(t)
			e.f.TamperIDToken = tc.tamper
			id, err := e.signIn(oidcAlice)
			if tc.reason == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			e.refused(id, err, tc.reason)
		})
	}
	for _, alg := range []string{"RS384", "RS512"} {
		t.Run(alg+" accepted", func(t *testing.T) {
			e := newOIDCEnv(t)
			e.f.Alg = alg
			e.ok(oidcAlice)
		})
	}
	t.Run("no nonce of our own", func(t *testing.T) {
		e := newOIDCEnv(t)
		e.f.TamperIDToken = claim("nonce", "")
		id, err := e.c.OIDCExchange(context.Background(), e.p, e.code(oidcAlice), oidcRedirect, oidcVerifier, "", *e.now)
		e.refused(id, err, "nonce_mismatch")
	})
}

// A token that another issuer signed is refused, whatever it claims.
func TestOIDCTokenOfAnotherIssuersKey(t *testing.T) {
	for kid, reason := range map[string]string{"k1": "id_token_signature", "k2": "id_token_unknown_key"} {
		t.Run(reason, func(t *testing.T) {
			e, other := newOIDCEnv(t), newOIDCEnv(t)
			other.f.RotateKey() // both fakes start with one key
			other.f.TamperIDToken = func(h, c map[string]any) { h["kid"], c["iss"] = kid, e.f.Issuer }
			if _, err := other.signIn(oidcAlice); err == nil {
				t.Fatal("accepted a token with another issuer")
			}
			// e answers with the token the other one signed.
			body, err := json.Marshal(map[string]string{"id_token": other.f.Issued()[0]})
			if err != nil {
				t.Fatal(err)
			}
			e.f.TokenBody = string(body)
			id, err := e.signIn(oidcAlice)
			e.refused(id, err, reason)
		})
	}
}

func TestOIDCEmailVerifiedOnlyJSONTrue(t *testing.T) {
	e := newOIDCEnv(t)
	for _, tc := range []struct {
		sent any
		want bool
	}{{true, true}, {false, false}, {nil, false}, {"true", false}, {1, false}, {[]bool{true}, false}} {
		u := oidcAlice
		u.EmailVerified = tc.sent
		if got := e.ok(u).EmailVerified; got != tc.want {
			t.Errorf("email_verified %#v gave %v", tc.sent, got)
		}
	}
	e.p.EmailVerifiedClaim = "checked"
	u := oidcAlice
	u.EmailVerified, u.Extra = false, map[string]any{"checked": true}
	if !e.ok(u).EmailVerified {
		t.Error("the mapped member was not read")
	}
}

func TestOIDCKeyRotation(t *testing.T) {
	e := newOIDCEnv(t)
	e.ok(oidcAlice)
	at := func(d time.Duration, jwks int, reason string) {
		t.Helper()
		*e.now = t0.Add(d)
		id, err := e.signIn(oidcAlice)
		if reason == "" && err != nil {
			t.Fatalf("at %v: %v", d, err)
		} else if reason != "" {
			e.refused(id, err, reason)
		}
		if got := e.f.Hits("jwks"); got != jwks {
			t.Fatalf("at %v: key fetches = %d, want %d", d, got, jwks)
		}
	}
	e.f.RotateKey()
	at(2*time.Minute, 2, "")
	e.f.RotateKey()
	at(2*time.Minute+30*time.Second, 2, "id_token_unknown_key")
	at(2*time.Minute+59*time.Second, 2, "id_token_unknown_key")
	// A failed refetch keeps the previous keys and also waits a minute.
	e.f.Fail["jwks"] = 500
	at(4*time.Minute, 3, "id_token_unknown_key")
	at(4*time.Minute+30*time.Second, 3, "id_token_unknown_key")
	e.f.Fail["jwks"] = 0
	at(6*time.Minute, 4, "")
}

func TestOIDCKeysAreDroppedWhenJWKSURIChanges(t *testing.T) {
	e := newOIDCEnv(t)
	if err := e.c.Discover(context.Background(), e.f.Issuer, *e.now); err != nil {
		t.Fatal(err)
	}
	*e.now = t0.Add(30 * time.Minute)
	e.ok(oidcAlice)
	// The document is an hour old and names another key set; the keys are not.
	e.f.TamperDiscovery = func(doc map[string]any) { doc["jwks_uri"] = e.f.Issuer + "/jwks?v=2" }
	*e.now = t0.Add(61 * time.Minute)
	e.ok(oidcAlice)
	if d, k := e.f.Hits("discovery"), e.f.Hits("jwks"); d != 2 || k != 2 {
		t.Fatalf("discovery fetches = %d, key fetches = %d, want 2 and 2", d, k)
	}
	// An unchanged jwks_uri keeps them.
	*e.now = t0.Add(122 * time.Minute)
	e.ok(oidcAlice) // both are over an hour old
	if k := e.f.Hits("jwks"); k != 3 {
		t.Fatalf("key fetches = %d, want 3", k)
	}
}

func TestOIDCKeySetLimits(t *testing.T) {
	// modulus is a number of the given length; it is no one's key.
	modulus := func(bits int) string {
		b := make([]byte, (bits+7)/8)
		for i := range b {
			b[i] = 0xff
		}
		b[0] >>= (8 - bits%8) % 8
		return base64.RawURLEncoding.EncodeToString(b)
	}
	extra := func(n string, count int) func(set map[string]any) {
		return func(set map[string]any) {
			keys := set["keys"].([]any)
			for range count {
				keys = append(keys, map[string]any{"kty": "RSA", "kid": "x", "n": n, "e": "AQAB"})
			}
			set["keys"] = keys
		}
	}
	for name, tc := range map[string]struct {
		set    func(set map[string]any)
		reason string
	}{
		"32 keys":   {extra(modulus(2048), 31), ""},
		"33 keys":   {extra(modulus(2048), 32), "provider_response"},
		"8192 bits": {extra(modulus(8192), 1), ""},
		"8193 bits": {extra(modulus(8193), 1), "provider_response"},
		"huge signer": {func(set map[string]any) {
			// The key that would verify the token: refused as fetched, so
			// no signature is ever checked against it.
			set["keys"].([]any)[0].(map[string]any)["n"] = modulus(1 << 20)
		}, "provider_response"},
		"no signing key": {func(set map[string]any) { set["keys"] = []any{} }, "provider_response"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newOIDCEnv(t)
			e.f.TamperJWKS = tc.set
			id, err := e.signIn(oidcAlice)
			if tc.reason == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			e.refused(id, err, tc.reason)
		})
	}
}

// Discovery, the token request and the key fetch each pass the address rule.
func TestOIDCEveryRequestIsGuarded(t *testing.T) {
	e := newOIDCEnv(t)
	var dials atomic.Int32
	g := e.f.Egress()
	allow := g.Allow
	g.Allow = func(a netip.Addr) bool { dials.Add(1); return allow(a) }
	e.c = social.NewWithEgress(social.Production, 5*time.Second, g)
	e.ok(oidcAlice)
	if got := dials.Load(); got != 3 {
		t.Fatalf("guarded connections = %d, want 3", got)
	}
}

func TestOIDCFailuresCarryNothingFromTheProvider(t *testing.T) {
	const marker = "SECRET-MARKER"
	shape := regexp.MustCompile(`^[a-z_]+$`)
	for name, set := range map[string]func(e *oidcEnv){
		"token error": func(e *oidcEnv) {
			e.f.Fail["token"], e.f.TokenBody = 400, `{"error":"`+marker+`","error_description":"`+marker+`"}`
		},
		"token answer": func(e *oidcEnv) { e.f.TokenBody = marker },
		"token itself": func(e *oidcEnv) { e.f.TokenBody = `{"id_token":"` + marker + `.b.c"}` },
		"key set": func(e *oidcEnv) {
			e.f.TamperJWKS = func(s map[string]any) { s["keys"] = marker }
		},
		"claim": func(e *oidcEnv) {
			e.f.TamperIDToken = func(_, c map[string]any) { c["iss"] = marker }
		},
		"kid": func(e *oidcEnv) {
			e.f.TamperIDToken = func(h, _ map[string]any) { h["kid"] = marker }
		},
		"discovery": func(e *oidcEnv) {
			e.f.TamperDiscovery = func(d map[string]any) { d["issuer"] = marker }
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newOIDCEnv(t)
			code := e.code(oidcAlice)
			set(e)
			e.f.TamperDiscovery = withMember(e.f.TamperDiscovery, "note", marker)
			*e.now = t0.Add(time.Hour) // the document is read again
			id, err := e.exchange(code)
			var f *social.Failure
			if id != nil || !errors.As(err, &f) {
				t.Fatalf("identity %v, error %v", id, err)
			}
			if strings.Contains(err.Error(), marker) || !shape.MatchString(f.Reason) {
				t.Fatalf("error = %q", err)
			}
		})
	}
}

func withMember(first func(map[string]any), key, value string) func(map[string]any) {
	return func(doc map[string]any) {
		doc[key] = value
		if first != nil {
			first(doc)
		}
	}
}

// Sign-ins that took the old keys all succeed after one refetch.
func TestOIDCConcurrentRotation(t *testing.T) {
	e := newOIDCEnv(t)
	e.ok(oidcAlice)
	e.f.RotateKey()
	*e.now = t0.Add(2 * time.Minute)
	const n = 8
	codes := make([]string, n)
	for i := range codes {
		codes[i] = e.code(oidcAlice)
	}
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range codes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = e.exchange(codes[i])
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("exchange %d: %v", i, err)
		}
	}
	if got := e.f.Hits("jwks"); got != 2 {
		t.Fatalf("key fetches = %d, want 2", got)
	}
}

// The same, in a fixed order: a caller whose keys another has since replaced
// gets the new ones without a fetch of its own.
func TestOIDCRefetchByAnotherSignInIsUsed(t *testing.T) {
	e := newOIDCEnv(t)
	first, second, err := e.c.RefetchTwice(context.Background(), e.f.Issuer, t0, t0.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if !first || !second || e.f.Hits("jwks") != 2 {
		t.Fatalf("first got keys %v, second %v, fetches %d", first, second, e.f.Hits("jwks"))
	}
}

func TestOIDCCallerGivingUpDoesNotPoisonKeyCache(t *testing.T) {
	e := newOIDCEnv(t)
	code := e.code(oidcAlice)
	// Only the key set is slow, and only the first time.
	var slow atomic.Bool
	slow.Store(true)
	e.f.TamperJWKS = func(map[string]any) {
		if slow.Swap(false) {
			time.Sleep(600 * time.Millisecond)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	// The deadline passes while the keys are fetched; the outcome of this call
	// does not matter, only what it leaves behind.
	_, _ = e.c.OIDCExchange(ctx, e.p, code, oidcRedirect, oidcVerifier, oidcNonce, *e.now)
	if got := e.f.Hits("jwks"); got != 1 {
		t.Fatalf("key fetches = %d, want 1", got)
	}
	*e.now = t0.Add(10 * time.Second) // inside the one-minute failure window
	if _, err := e.signIn(oidcAlice); err != nil {
		t.Fatalf("a caller that gave up broke the next sign-in: %v", err)
	}
}

// What a token without a key ID does with the key sets a provider may have.
func TestOIDCTokenWithoutKeyID(t *testing.T) {
	// keys replaces the set with copies of the signing key, one per ID ("": no
	// kid member). With wrongLast, the last one is another key.
	keys := func(wrongLast bool, ids ...string) func(set map[string]any) {
		return func(set map[string]any) {
			signer := set["keys"].([]any)[0].(map[string]any)
			var out []any
			for i, id := range ids {
				k := maps.Clone(signer)
				delete(k, "kid")
				if id != "" {
					k["kid"] = id
				}
				if wrongLast && i == len(ids)-1 {
					k["n"] = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0xff}, 256))
				}
				out = append(out, k)
			}
			set["keys"] = out
		}
	}
	for name, tc := range map[string]struct {
		set    func(set map[string]any)
		reason string // "": accepted
	}{
		"several keys with IDs": {keys(false, "a", "b"), "id_token_unknown_key"},
		"one key with an ID":    {keys(false, "a"), "id_token_unknown_key"},
		"one key without":       {keys(false, ""), ""},
		// Keys without an ID replace one another: only the last can verify.
		"several without, signer last":  {keys(false, "", ""), ""},
		"several without, signer first": {keys(true, "", ""), "id_token_signature"},
		"one without among some with":   {keys(false, "a", ""), ""},
	} {
		t.Run(name, func(t *testing.T) {
			e := newOIDCEnv(t)
			e.f.TamperJWKS = tc.set
			e.f.TamperIDToken = func(h, _ map[string]any) { delete(h, "kid") }
			id, err := e.signIn(oidcAlice)
			if tc.reason == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			e.refused(id, err, tc.reason)
		})
	}
}
