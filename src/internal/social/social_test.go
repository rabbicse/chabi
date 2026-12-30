package social_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/social"
	"github.com/rabbicse/chabi/src/internal/social/socialtest"
)

const redirectURI = "https://app.example/callback"

// noNonce, as the expected nonce of env.google, means an empty nonce.
const noNonce = "\x00"

var t0 = time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

type env struct {
	t   *testing.T
	f   *socialtest.Fake
	c   *social.Client
	s   social.Settings
	mu  sync.Mutex
	cur time.Time
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, f: socialtest.New(t), cur: t0, s: social.Settings{ClientID: "client-1", ClientSecret: socialtest.DefaultClientSecret}}
	e.f.Now = e.now
	e.c = e.f.Client(5 * time.Second)
	return e
}

func (e *env) now() time.Time  { e.mu.Lock(); defer e.mu.Unlock(); return e.cur }
func (e *env) set(d time.Time) { e.mu.Lock(); e.cur = d; e.mu.Unlock() }

func pkce() (verifier, challenge string) {
	verifier = "verifier-0123456789-0123456789-0123456789-abc"
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:])
}

type result struct {
	id   *social.Identity
	err  error
	code string
}

func (e *env) google(u socialtest.GoogleUser, expectNonce string) result {
	e.t.Helper()
	verifier, challenge := pkce()
	authURL, err := e.c.AuthorizationURL(social.Google, e.s, redirectURI, "state-1", challenge, "nonce-1")
	if err != nil {
		e.t.Fatal(err)
	}
	code, _ := e.f.ConsentGoogle(authURL, u)
	switch expectNonce {
	case "":
		expectNonce = "nonce-1"
	case noNonce:
		expectNonce = ""
	}
	id, err := e.c.Exchange(context.Background(), social.Google, e.s, code, redirectURI, verifier, expectNonce, e.now())
	return result{id, err, code}
}

func (e *env) github(u socialtest.GitHubUser) result {
	e.t.Helper()
	verifier, challenge := pkce()
	authURL, err := e.c.AuthorizationURL(social.GitHub, e.s, redirectURI, "state-1", challenge, "")
	if err != nil {
		e.t.Fatal(err)
	}
	code, _ := e.f.ConsentGitHub(authURL, u)
	id, err := e.c.Exchange(context.Background(), social.GitHub, e.s, code, redirectURI, verifier, "", e.now())
	return result{id, err, code}
}

var reasonShape = regexp.MustCompile(`^[a-z0-9_]+$`)

// failure asserts err is a *social.Failure with a fixed-token reason.
func failure(t *testing.T, err error) *social.Failure {
	t.Helper()
	var f *social.Failure
	if !errors.As(err, &f) {
		t.Fatalf("want *social.Failure, got %v", err)
	}
	if !reasonShape.MatchString(f.Reason) {
		t.Fatalf("reason %q is not a short fixed token", f.Reason)
	}
	if f.Error() != "social: "+f.Reason {
		t.Fatalf("Error() = %q", f.Error())
	}
	return f
}

var alice = socialtest.GoogleUser{Sub: "g-sub-1", Email: "alice@example.com", Name: "Alice", EmailVerified: true}

func TestAuthorizationURL(t *testing.T) {
	c := social.New(social.Production, time.Second)
	s := social.Settings{ClientID: "cid", ClientSecret: "sec"}
	parse := func(raw string) (*url.URL, url.Values) {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return u, u.Query()
	}
	t.Run("google", func(t *testing.T) {
		raw, err := c.AuthorizationURL(social.Google, s, redirectURI, "st", "chal", "non")
		if err != nil {
			t.Fatal(err)
		}
		u, q := parse(raw)
		if u.Scheme+"://"+u.Host+u.Path != "https://accounts.google.com/o/oauth2/v2/auth" {
			t.Fatalf("url = %s", raw)
		}
		want := url.Values{"response_type": {"code"}, "client_id": {"cid"}, "redirect_uri": {redirectURI},
			"scope": {"openid email profile"}, "state": {"st"}, "nonce": {"non"},
			"code_challenge": {"chal"}, "code_challenge_method": {"S256"}}
		if len(q) != len(want) {
			t.Fatalf("query = %v", q)
		}
		for k, v := range want {
			if q.Get(k) != v[0] {
				t.Errorf("%s = %q, want %q", k, q.Get(k), v[0])
			}
		}
		if strings.Contains(raw, "sec") && strings.Contains(raw, "client_secret") {
			t.Fatal("secret in URL")
		}
	})
	t.Run("github", func(t *testing.T) {
		raw, err := c.AuthorizationURL(social.GitHub, s, redirectURI, "st", "chal", "non")
		if err != nil {
			t.Fatal(err)
		}
		u, q := parse(raw)
		if u.Scheme+"://"+u.Host+u.Path != "https://github.com/login/oauth/authorize" {
			t.Fatalf("url = %s", raw)
		}
		want := url.Values{"client_id": {"cid"}, "redirect_uri": {redirectURI}, "scope": {"read:user user:email"},
			"state": {"st"}, "code_challenge": {"chal"}, "code_challenge_method": {"S256"}}
		if len(q) != len(want) || q.Has("nonce") {
			t.Fatalf("query = %v", q)
		}
		for k, v := range want {
			if q.Get(k) != v[0] {
				t.Errorf("%s = %q, want %q", k, q.Get(k), v[0])
			}
		}
	})
	t.Run("unknown", func(t *testing.T) {
		if _, err := c.AuthorizationURL("facebook", s, redirectURI, "st", "chal", "non"); err == nil {
			t.Fatal("unknown provider accepted")
		}
	})
}

func TestSupportedAndProduction(t *testing.T) {
	if !social.Supported("google") || !social.Supported("github") || social.Supported("facebook") || social.Supported("") {
		t.Fatal("Supported")
	}
	p := social.Production
	if p.GoogleAuth != "https://accounts.google.com/o/oauth2/v2/auth" || p.GoogleToken != "https://oauth2.googleapis.com/token" ||
		p.GoogleJWKS != "https://www.googleapis.com/oauth2/v3/certs" || p.GitHubAuth != "https://github.com/login/oauth/authorize" ||
		p.GitHubToken != "https://github.com/login/oauth/access_token" || p.GitHubUser != "https://api.github.com/user" ||
		p.GitHubEmails != "https://api.github.com/user/emails" {
		t.Fatalf("Production = %+v", p)
	}
}

func TestGoogleExchange(t *testing.T) {
	e := newEnv(t)
	r := e.google(alice, "")
	if r.err != nil {
		t.Fatal(r.err)
	}
	if *r.id != (social.Identity{Subject: "g-sub-1", Email: "alice@example.com", Name: "Alice", EmailVerified: true}) {
		t.Fatalf("identity = %+v", r.id)
	}
}

func TestGoogleIDTokenRules(t *testing.T) {
	cases := []struct {
		name   string
		tamper func(e *env, h, c map[string]any)
		user   socialtest.GoogleUser
		domain []string
		nonce  string
		want   string // "" = success
	}{
		{name: "bad_signature", tamper: func(e *env, h, c map[string]any) { h[socialtest.BadSignature] = true }, want: "id_token_signature"},
		{name: "alg_none", tamper: func(e *env, h, c map[string]any) { h["alg"] = "none" }, want: "id_token_algorithm"},
		{name: "alg_hs256", tamper: func(e *env, h, c map[string]any) { h["alg"] = "HS256" }, want: "id_token_algorithm"},
		{name: "alg_rs512", tamper: func(e *env, h, c map[string]any) { h["alg"] = "RS512" }, want: "id_token_algorithm"},
		{name: "unknown_kid", tamper: func(e *env, h, c map[string]any) { h["kid"] = "nope" }, want: "id_token_unknown_key"},
		{name: "wrong_iss", tamper: func(e *env, h, c map[string]any) { c["iss"] = "https://evil.example" }, want: "id_token_issuer"},
		{name: "iss_missing", tamper: func(e *env, h, c map[string]any) { delete(c, "iss") }, want: "id_token_issuer"},
		{name: "iss_without_scheme_ok", tamper: func(e *env, h, c map[string]any) { c["iss"] = "accounts.google.com" }},
		{name: "wrong_aud", tamper: func(e *env, h, c map[string]any) { c["aud"] = "other-client" }, want: "id_token_audience"},
		{name: "two_audiences", tamper: func(e *env, h, c map[string]any) { c["aud"] = []string{"client-1", "other-client"} }, want: "id_token_audience"},
		{name: "wrong_azp", tamper: func(e *env, h, c map[string]any) { c["azp"] = "other-client" }, want: "id_token_azp"},
		{name: "expired", tamper: func(e *env, h, c map[string]any) { c["exp"] = e.now().Add(-61 * time.Second).Unix() }, want: "id_token_expired"},
		{name: "exp_within_skew_ok", tamper: func(e *env, h, c map[string]any) { c["exp"] = e.now().Add(-30 * time.Second).Unix() }},
		{name: "iat_future", tamper: func(e *env, h, c map[string]any) { c["iat"] = e.now().Add(2 * time.Minute).Unix() }, want: "id_token_iat"},
		{name: "iat_old", tamper: func(e *env, h, c map[string]any) { c["iat"] = e.now().Add(-6 * time.Minute).Unix() }, want: "id_token_iat"},
		{name: "iat_missing", tamper: func(e *env, h, c map[string]any) { delete(c, "iat") }, want: "id_token_iat"},
		{name: "wrong_nonce", nonce: "another-nonce", want: "nonce_mismatch"},
		{name: "nonce_missing", tamper: func(e *env, h, c map[string]any) { delete(c, "nonce") }, want: "nonce_mismatch"},
		{name: "empty_expected_nonce_and_no_claim", tamper: func(e *env, h, c map[string]any) { delete(c, "nonce") }, nonce: noNonce, want: "nonce_mismatch"},
		{name: "email_unverified", user: socialtest.GoogleUser{Sub: "s", Email: "a@example.com"}, want: "email_unverified"},
		{name: "email_verified_string", tamper: func(e *env, h, c map[string]any) { c["email_verified"] = "true" }, want: "id_token_malformed"}, // jwt.Verify's claim struct wants a bool,
		{name: "email_verified_missing", tamper: func(e *env, h, c map[string]any) { delete(c, "email_verified") }, want: "email_unverified"},
		{name: "email_missing", tamper: func(e *env, h, c map[string]any) { delete(c, "email") }, want: "id_token_claims"},
		{name: "sub_missing", tamper: func(e *env, h, c map[string]any) { delete(c, "sub") }, want: "id_token_claims"},
		{name: "hd_not_allowed", domain: []string{"corp.example"}, user: socialtest.GoogleUser{Sub: "s", Email: "a@x.example", HD: "x.example", EmailVerified: true}, want: "domain_not_allowed"},
		{name: "hd_case_differs", domain: []string{"corp.example"}, user: socialtest.GoogleUser{Sub: "s", Email: "a@corp.example", HD: "CORP.example", EmailVerified: true}, want: "domain_not_allowed"},
		{name: "hd_missing_when_required", domain: []string{"corp.example"}, want: "domain_not_allowed"},
		{name: "hd_allowed_ok", domain: []string{"other.example", "corp.example"}, user: socialtest.GoogleUser{Sub: "s", Email: "a@corp.example", HD: "corp.example", EmailVerified: true}},
		{name: "hd_any_when_empty_ok", user: socialtest.GoogleUser{Sub: "s", Email: "a@x.example", HD: "x.example", EmailVerified: true}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			if tc.tamper != nil {
				e.f.TamperIDToken = func(h, c map[string]any) { tc.tamper(e, h, c) }
			}
			e.s.AllowedDomains = tc.domain
			u := tc.user
			if u.Sub == "" {
				u = alice
			}
			r := e.google(u, tc.nonce)
			if tc.want == "" {
				if r.err != nil {
					t.Fatalf("want success, got %v", r.err)
				}
				return
			}
			if r.err == nil {
				t.Fatalf("want %s, got identity %+v", tc.want, r.id)
			}
			if f := failure(t, r.err); f.Reason != tc.want {
				t.Fatalf("reason = %q, want %q", f.Reason, tc.want)
			}
			if r.id != nil {
				t.Fatal("identity returned with an error")
			}
		})
	}
}

func TestJWKSRotation(t *testing.T) {
	e := newEnv(t)
	step := func(at time.Time, wantOK bool, wantFetches int, why string) {
		t.Helper()
		e.set(at)
		r := e.google(alice, "")
		if (r.err == nil) != wantOK {
			t.Fatalf("%s: err = %v, want ok=%v", why, r.err, wantOK)
		}
		if !wantOK {
			if f := failure(t, r.err); f.Reason != "id_token_unknown_key" {
				t.Fatalf("%s: reason %q", why, f.Reason)
			}
		}
		if got := e.f.JWKSFetches(); got != wantFetches {
			t.Fatalf("%s: fetches = %d, want %d", why, got, wantFetches)
		}
	}
	step(t0, true, 1, "first use fetches")
	step(t0.Add(30*time.Second), true, 1, "cache hit")
	e.f.RotateKey()
	step(t0.Add(30*time.Second), false, 1, "unknown kid within a minute of the fetch: no refetch")
	step(t0.Add(2*time.Minute), true, 2, "unknown kid after a minute: one refetch")
	e.f.RotateKey()
	step(t0.Add(2*time.Minute+10*time.Second), false, 2, "second rotation within a minute: no fetch")
	step(t0.Add(4*time.Minute), true, 3, "after a minute: refetch")
	step(t0.Add(4*time.Minute+59*time.Minute), true, 3, "cache just under an hour old")
	step(t0.Add(5*time.Minute+61*time.Minute), true, 4, "cache older than an hour is refetched")
}

func TestGitHubExchange(t *testing.T) {
	e := newEnv(t)
	emails := []socialtest.GitHubEmail{{Email: "other@example.com", Verified: true}, {Email: "octo@example.com", Primary: true, Verified: true}}
	r := e.github(socialtest.GitHubUser{ID: 12345, Login: "octocat", Name: "The Octocat", Emails: emails})
	if r.err != nil {
		t.Fatal(r.err)
	}
	if *r.id != (social.Identity{Subject: "12345", Email: "octo@example.com", Name: "The Octocat", EmailVerified: true}) {
		t.Fatalf("identity = %+v", r.id)
	}
	r = e.github(socialtest.GitHubUser{ID: 12345, Login: "octocat", Emails: emails})
	if r.err != nil || r.id.Name != "octocat" {
		t.Fatalf("name fallback: %+v, %v", r.id, r.err)
	}
}

func TestGitHubEmailRules(t *testing.T) {
	cases := map[string][]socialtest.GitHubEmail{
		"none_verified":        {{Email: "a@example.com", Primary: true}, {Email: "b@example.com"}},
		"verified_not_primary": {{Email: "a@example.com", Verified: true}},
		"primary_not_verified": {{Email: "a@example.com", Primary: true}, {Email: "b@example.com", Verified: true}},
		"no_emails":            nil,
	}
	for name, emails := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			r := e.github(socialtest.GitHubUser{ID: 7, Login: "u", Emails: emails})
			if r.err == nil {
				t.Fatalf("accepted %+v", r.id)
			}
			if f := failure(t, r.err); f.Reason != "github_no_verified_email" {
				t.Fatalf("reason = %q", f.Reason)
			}
		})
	}
}

func TestExchangeSendsVerifier(t *testing.T) {
	e := newEnv(t)
	verifier, _ := pkce()
	if r := e.google(alice, ""); r.err != nil {
		t.Fatal(r.err)
	}
	if r := e.github(socialtest.GitHubUser{ID: 1, Login: "u", Emails: []socialtest.GitHubEmail{{Email: "u@example.com", Primary: true, Verified: true}}}); r.err != nil {
		t.Fatal(r.err)
	}
	reqs := e.f.TokenRequests()
	if len(reqs) != 2 {
		t.Fatalf("token requests = %d", len(reqs))
	}
	for i, q := range reqs {
		if q.Get("code_verifier") != verifier || q.Get("client_secret") != socialtest.DefaultClientSecret || q.Get("redirect_uri") != redirectURI || q.Get("client_id") != "client-1" || q.Get("code") == "" {
			t.Errorf("request %d form = %v", i, q)
		}
	}
	if reqs[0].Get("grant_type") != "authorization_code" {
		t.Errorf("google grant_type = %q", reqs[0].Get("grant_type"))
	}
	// The fake refuses GitHub token requests without Accept: application/json and
	// every request without User-Agent: chabi, so success above proves both.
}

func TestFakeRefusalsReachTheClient(t *testing.T) {
	check := func(name string, mutate func(e *env, r *social.Settings, verifier, redirect *string)) {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			verifier, challenge := pkce()
			redirect := redirectURI
			authURL, _ := e.c.AuthorizationURL(social.Google, e.s, redirectURI, "st", challenge, "nonce-1")
			code, _ := e.f.ConsentGoogle(authURL, alice)
			s := e.s
			mutate(e, &s, &verifier, &redirect)
			_, err := e.c.Exchange(context.Background(), social.Google, s, code, redirect, verifier, "nonce-1", e.now())
			f := failure(t, err)
			if f.Reason != "provider_status" {
				t.Fatalf("reason = %q", f.Reason)
			}
		})
	}
	check("wrong_secret", func(e *env, s *social.Settings, v, r *string) { s.ClientSecret = "wrong" })
	check("wrong_redirect", func(e *env, s *social.Settings, v, r *string) { *r = "https://evil.example/cb" })
	check("wrong_verifier", func(e *env, s *social.Settings, v, r *string) { *v = "a-different-verifier-0123456789-0123456789" })
	t.Run("code_reuse", func(t *testing.T) {
		e := newEnv(t)
		first := e.google(alice, "")
		if first.err != nil {
			t.Fatal(first.err)
		}
		verifier, _ := pkce()
		_, err := e.c.Exchange(context.Background(), social.Google, e.s, first.code, redirectURI, verifier, "nonce-1", e.now())
		if f := failure(t, err); f.Reason != "provider_status" {
			t.Fatalf("reason = %q", f.Reason)
		}
	})
}

func TestProviderHTTPLimits(t *testing.T) {
	ghUser := socialtest.GitHubUser{ID: 9, Login: "u", Emails: []socialtest.GitHubEmail{{Email: "u@example.com", Primary: true, Verified: true}}}
	type run func(e *env) result
	google := func(e *env) result { return e.google(alice, "") }
	github := func(e *env) result { return e.github(ghUser) }
	cases := []struct {
		name  string
		setup func(e *env)
		run   run
		want  string
	}{
		{"status_500", func(e *env) { e.f.Fail["google_token"] = 500 }, google, "provider_status"},
		{"status_500_jwks", func(e *env) { e.f.Fail["google_jwks"] = 500 }, google, "provider_status"},
		{"status_500_github_token", func(e *env) { e.f.Fail["github_token"] = 500 }, github, "provider_status"},
		{"status_500_github_user", func(e *env) { e.f.Fail["github_user"] = 500 }, github, "provider_status"},
		{"status_500_github_emails", func(e *env) { e.f.Fail["github_emails"] = 500 }, github, "provider_status"},
		{"timeout", func(e *env) { e.f.Delay = 2 * time.Second; e.c = e.f.Client(200 * time.Millisecond) }, google, "provider_timeout"},
		{"redirect_google", func(e *env) { e.f.Redirect = true }, google, "provider_redirect"},
		{"redirect_github", func(e *env) { e.f.Redirect = true }, github, "provider_redirect"},
		{"oversized_google", func(e *env) { e.f.BigBody = true }, google, "provider_body_too_large"},
		{"oversized_github", func(e *env) { e.f.BigBody = true }, github, "provider_body_too_large"},
		{"github_error_in_200", func(e *env) { e.f.GitHubErrorIn200 = true }, github, "github_token_error"},
		{"unreachable", func(e *env) { e.f.Close() }, google, "provider_unreachable"},
		{"unreachable_github", func(e *env) { e.f.Close() }, github, "provider_unreachable"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			tc.setup(e)
			r := tc.run(e)
			if r.err == nil {
				t.Fatalf("accepted %+v", r.id)
			}
			f := failure(t, r.err)
			if f.Reason != tc.want {
				t.Fatalf("reason = %q, want %q", f.Reason, tc.want)
			}
			for _, secret := range []string{r.code, e.s.ClientSecret, "gho_", "ya29.", "ey"} {
				if strings.Contains(f.Reason, secret) || strings.Contains(r.err.Error(), secret) {
					t.Fatalf("error leaks %q: %v", secret, r.err)
				}
			}
		})
	}
}

func TestOversizedBoundary(t *testing.T) {
	// The fake pads to exactly 1 MiB + 1 byte; the cap must be on that byte.
	e := newEnv(t)
	e.f.BigBody = true
	r := e.google(alice, "")
	if f := failure(t, r.err); f.Reason != "provider_body_too_large" {
		t.Fatalf("reason = %q", f.Reason)
	}
}

func TestExchangeRefusals(t *testing.T) {
	e := newEnv(t)
	if _, err := e.c.Exchange(context.Background(), "facebook", e.s, "c", redirectURI, "v", "n", e.now()); failure(t, err).Reason != "unknown_provider" {
		t.Fatal("unknown provider")
	}
	for _, p := range []string{social.Google, social.GitHub} {
		for name, s := range map[string]social.Settings{
			"empty_client_id": {ClientSecret: "x"},
			"empty_secret":    {ClientID: "x"},
		} {
			_, err := e.c.Exchange(context.Background(), p, s, "c", redirectURI, "v", "n", e.now())
			if f := failure(t, err); f.Reason != "client_not_configured" {
				t.Fatalf("%s %s: reason %q", p, name, f.Reason)
			}
		}
	}
	if len(e.f.TokenRequests()) != 0 {
		t.Fatal("a request was sent without credentials")
	}
}

func TestExchangeHonoursContext(t *testing.T) {
	for _, provider := range []string{social.Google, social.GitHub} {
		t.Run(provider, func(t *testing.T) {
			e := newEnv(t)
			e.f.Delay = 3 * time.Second
			e.c = e.f.Client(30 * time.Second) // the client's own timeout must not be what ends the call
			verifier, challenge := pkce()
			authURL, _ := e.c.AuthorizationURL(provider, e.s, redirectURI, "st", challenge, "nonce-1")
			var code string
			if provider == social.Google {
				code, _ = e.f.ConsentGoogle(authURL, alice)
			} else {
				code, _ = e.f.ConsentGitHub(authURL, socialtest.GitHubUser{ID: 1, Login: "u"})
			}
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			start := time.Now()
			_, err := e.c.Exchange(ctx, provider, e.s, code, redirectURI, verifier, "nonce-1", e.now())
			if f := failure(t, err); f.Reason != "provider_timeout" {
				t.Fatalf("reason = %q", f.Reason)
			}
			if time.Since(start) > 2*time.Second {
				t.Fatal("the context deadline was ignored")
			}
		})
	}
}

func TestBodyCapBoundary(t *testing.T) {
	// A body of exactly 1 MiB is allowed; one byte more is not (see the oversized cases).
	e := newEnv(t)
	e.f.ExactBody = true
	if r := e.google(alice, ""); r.err != nil {
		t.Fatalf("google: %v", r.err)
	}
	ghUser := socialtest.GitHubUser{ID: 9, Login: "u", Emails: []socialtest.GitHubEmail{{Email: "u@example.com", Primary: true, Verified: true}}}
	if r := e.github(ghUser); r.err != nil {
		t.Fatalf("github: %v", r.err)
	}
}

func TestFakeRequiresPKCE(t *testing.T) {
	cases := map[string]string{
		"no_challenge": "",
		"plain_method": "plain",
	}
	for name, method := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			verifier, challenge := pkce()
			authURL, _ := e.c.AuthorizationURL(social.GitHub, e.s, redirectURI, "st", challenge, "")
			u, _ := url.Parse(authURL)
			q := u.Query()
			if name == "no_challenge" {
				q.Del("code_challenge")
			}
			if method == "" {
				q.Del("code_challenge_method")
			} else {
				q.Set("code_challenge_method", method)
				q.Set("code_challenge", verifier) // plain would match a plain verifier
			}
			u.RawQuery = q.Encode()
			code, _ := e.f.ConsentGitHub(u.String(), socialtest.GitHubUser{ID: 1, Login: "u"})
			_, err := e.c.Exchange(context.Background(), social.GitHub, e.s, code, redirectURI, verifier, "", e.now())
			if f := failure(t, err); f.Reason != "github_token_error" {
				t.Fatalf("reason = %q", f.Reason)
			}
		})
	}
	t.Run("missing_verifier", func(t *testing.T) {
		e := newEnv(t)
		_, challenge := pkce()
		authURL, _ := e.c.AuthorizationURL(social.GitHub, e.s, redirectURI, "st", challenge, "")
		code, _ := e.f.ConsentGitHub(authURL, socialtest.GitHubUser{ID: 1, Login: "u"})
		_, err := e.c.Exchange(context.Background(), social.GitHub, e.s, code, redirectURI, "", "", e.now())
		if f := failure(t, err); f.Reason != "github_token_error" {
			t.Fatalf("reason = %q", f.Reason)
		}
	})
	t.Run("secret_must_match_exactly", func(t *testing.T) {
		e := newEnv(t)
		e.s.ClientSecret = "sealed-looking-value"
		if r := e.google(alice, ""); r.err == nil {
			t.Fatal("a secret other than the fake's was accepted")
		}
	})
}

func TestJWKSConcurrentRotation(t *testing.T) {
	e := newEnv(t)
	if r := e.google(alice, ""); r.err != nil {
		t.Fatal(r.err)
	}
	e.f.RotateKey()
	e.set(t0.Add(2 * time.Minute))
	verifier, challenge := pkce()
	const n = 8
	codes := make([]string, n)
	for i := range codes {
		authURL, _ := e.c.AuthorizationURL(social.Google, e.s, redirectURI, "st", challenge, "nonce-1")
		codes[i], _ = e.f.ConsentGoogle(authURL, alice)
	}
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range codes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = e.c.Exchange(context.Background(), social.Google, e.s, codes[i], redirectURI, verifier, "nonce-1", e.now())
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("exchange %d: %v", i, err)
		}
	}
	if got := e.f.JWKSFetches(); got > 2 { // 1 initial + at most 1 refetch
		t.Fatalf("fetches = %d, want at most 2", got)
	}
}

func TestJWKSOutageIsRateLimited(t *testing.T) {
	t.Run("no_cache", func(t *testing.T) {
		e := newEnv(t)
		e.f.Fail["google_jwks"] = 500
		for i := 0; i < 5; i++ {
			r := e.google(alice, "")
			if f := failure(t, r.err); f.Reason != "provider_status" {
				t.Fatalf("sign-in %d: reason %q", i, f.Reason)
			}
		}
		if got := e.f.JWKSFetches(); got != 1 {
			t.Fatalf("fetches = %d, want 1", got)
		}
		e.set(t0.Add(90 * time.Second))
		e.f.Fail["google_jwks"] = 0
		if r := e.google(alice, ""); r.err != nil {
			t.Fatalf("after the outage: %v", r.err)
		}
		if got := e.f.JWKSFetches(); got != 2 {
			t.Fatalf("fetches = %d, want 2", got)
		}
	})
	t.Run("unknown_kid_with_cache", func(t *testing.T) {
		e := newEnv(t)
		if r := e.google(alice, ""); r.err != nil {
			t.Fatal(r.err)
		}
		e.f.Fail["google_jwks"] = 500
		e.f.TamperIDToken = func(h, c map[string]any) { h["kid"] = "nope" }
		e.set(t0.Add(2 * time.Minute))
		for i := 0; i < 5; i++ {
			if r := e.google(alice, ""); r.err == nil {
				t.Fatal("accepted")
			}
		}
		if got := e.f.JWKSFetches(); got != 2 {
			t.Fatalf("fetches = %d, want 2 (initial + one failed refetch)", got)
		}
	})
}

func TestJWKSWithoutSigningKeyKeepsCache(t *testing.T) {
	bodies := map[string]string{
		"empty_object": `{}`,
		"null":         `null`,
		"no_keys":      `{"keys":[]}`,
		"ec_only":      `{"keys":[{"kty":"EC","kid":"k1","use":"sig","crv":"P-256","x":"AAAA","y":"AAAA"}]}`,
		"enc_use_only": `{"keys":[{"kty":"RSA","kid":"k1","use":"enc","n":"AQAB","e":"AQAB"}]}`,
	}
	for name, body := range bodies {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			if r := e.google(alice, ""); r.err != nil {
				t.Fatal(r.err)
			}
			e.f.JWKSBody = body
			e.f.TamperIDToken = func(h, c map[string]any) { h["kid"] = "nope" }
			e.set(t0.Add(2 * time.Minute))
			r := e.google(alice, "") // unknown kid: refetch gets the bad set
			if r.err == nil {
				t.Fatal("accepted")
			}
			if got := e.f.JWKSFetches(); got != 2 {
				t.Fatalf("fetches = %d, want 2", got)
			}
			e.f.JWKSBody, e.f.TamperIDToken = "", nil
			e.set(t0.Add(2*time.Minute + 5*time.Second))
			if r := e.google(alice, ""); r.err != nil {
				t.Fatalf("the good cache was replaced: %v", r.err)
			}
			if got := e.f.JWKSFetches(); got != 2 {
				t.Fatalf("fetches = %d, want 2", got)
			}
		})
	}
	t.Run("first_fetch_bad", func(t *testing.T) {
		e := newEnv(t)
		e.f.JWKSBody = `{}`
		r := e.google(alice, "")
		if f := failure(t, r.err); f.Reason != "provider_response" {
			t.Fatalf("reason = %q", f.Reason)
		}
	})
}

func TestCallerGivingUpDoesNotPoisonKeyCache(t *testing.T) {
	e := newEnv(t)
	e.f.JWKSDelay = 600 * time.Millisecond
	verifier, challenge := pkce()
	authURL, _ := e.c.AuthorizationURL(social.Google, e.s, redirectURI, "st", challenge, "nonce-1")
	code, _ := e.f.ConsentGoogle(authURL, alice)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	// The deadline passes while the key set is being fetched; the outcome of
	// this call does not matter, only what it leaves behind.
	_, _ = e.c.Exchange(ctx, social.Google, e.s, code, redirectURI, verifier, "nonce-1", e.now())

	e.f.JWKSDelay = 0
	e.set(t0.Add(10 * time.Second)) // inside the one-minute failure window
	if r := e.google(alice, ""); r.err != nil {
		t.Fatalf("a caller that gave up broke the next sign-in: %v", r.err)
	}
}

func TestKeysOlderThanAnHourAreNotUsed(t *testing.T) {
	e := newEnv(t)
	if r := e.google(alice, ""); r.err != nil {
		t.Fatal(r.err)
	}
	e.f.Fail["google_jwks"] = 500
	e.set(t0.Add(time.Hour + time.Second))
	r := e.google(alice, "")
	if r.err == nil {
		t.Fatal("a key older than an hour was accepted after the refetch failed")
	}
	if f := failure(t, r.err); f.Reason != "provider_status" {
		t.Fatalf("reason = %q", f.Reason)
	}
	// And the keys come back once the provider does.
	e.f.Fail["google_jwks"] = 0
	e.set(t0.Add(time.Hour + 2*time.Minute))
	if r := e.google(alice, ""); r.err != nil {
		t.Fatalf("after recovery: %v", r.err)
	}
}

func TestDefaultClient(t *testing.T) {
	if social.Default() == nil {
		t.Fatal("nil client")
	}
}
