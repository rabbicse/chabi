package fakechabi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/jwt"
)

// noRedirects shows the fake's answers as they are.
var noRedirects = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

type reply struct {
	status int
	header http.Header
	text   string
	body   map[string]any
}

func (r reply) data() map[string]any { d, _ := r.body["data"].(map[string]any); return d }
func (r reply) code() string {
	if e, ok := r.body["error"].(map[string]any); ok {
		return str(e, "code")
	}
	return str(r.body, "error")
}

func do(t *testing.T, req *http.Request) reply {
	t.Helper()
	res, err := noRedirects.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	text, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	r := reply{status: res.StatusCode, header: res.Header, text: string(text)}
	json.Unmarshal(text, &r.body)
	return r
}

func newRequest(t *testing.T, method, target, contentType string, body []byte) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, target, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	return req
}

func post(t *testing.T, c *Chabi, route string, body map[string]any) reply {
	t.Helper()
	text, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return do(t, newRequest(t, "POST", c.URL+route, "application/json", text))
}

func postForm(t *testing.T, c *Chabi, form url.Values) reply {
	t.Helper()
	return do(t, newRequest(t, "POST", c.URL+Token, "application/x-www-form-urlencoded", []byte(form.Encode())))
}

func get(t *testing.T, c *Chabi, route, bearer string) reply {
	t.Helper()
	req := newRequest(t, "GET", c.URL+route, "", nil)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	return do(t, req)
}

func expect(t *testing.T, what string, r reply, status int, code string) {
	t.Helper()
	if r.status != status || r.code() != code {
		t.Errorf("%s: got %d %q, want %d %q (%s)", what, r.status, r.code(), status, code, r.text)
	}
}

func signIn(t *testing.T, c *Chabi) map[string]any {
	t.Helper()
	r := post(t, c, Login, map[string]any{"client_id": c.ClientID, "email": c.User.Email, "password": c.User.Password})
	expect(t, "login", r, 200, "")
	return r.data()
}

func TestSignInRefreshAndSignOut(t *testing.T) {
	c := New(t)
	first := signIn(t, c)
	if me := get(t, c, Me, str(first, "access_token")); me.status != 200 || str(me.data(), "email") != c.User.Email {
		t.Errorf("the profile is %d %s", me.status, me.text)
	}

	refresh := func(token string) reply {
		return post(t, c, Refresh, map[string]any{"client_id": c.ClientID, "refresh_token": token})
	}
	second := refresh(str(first, "refresh_token"))
	expect(t, "a refresh", second, 200, "")
	if second.data()["session_id"] != first["session_id"] || second.data()["refresh_token"] == first["refresh_token"] {
		t.Error("a refresh must keep the session and change the token")
	}
	expect(t, "an unknown token", refresh("rt_unknown"), 401, "invalid_refresh_token")
	// A second use ends the session, for the token that was good until now too.
	expect(t, "a used token", refresh(str(first, "refresh_token")), 401, "refresh_token_reused")
	expect(t, "the newest token after that", refresh(str(second.data(), "refresh_token")), 401, "invalid_refresh_token")
	expect(t, "an access token after that", get(t, c, Me, str(second.data(), "access_token")), 401, "invalid_token")

	third := signIn(t, c)
	if r := post(t, c, Logout, map[string]any{"client_id": c.ClientID, "refresh_token": third["refresh_token"]}); r.status != 204 || r.text != "" {
		t.Errorf("logout gave %d %q", r.status, r.text)
	}
	expect(t, "a refresh after logout", refresh(str(third, "refresh_token")), 401, "invalid_refresh_token")

	// The token is spent before the account is looked at.
	fourth := signIn(t, c)
	c.Disable(c.User.Email)
	expect(t, "a disabled user", refresh(str(fourth, "refresh_token")), 403, "account_disabled")
	expect(t, "the same token again", refresh(str(fourth, "refresh_token")), 401, "refresh_token_reused")
}

func TestRequestsAreCheckedAsChabiDoes(t *testing.T) {
	c := New(t)
	login := map[string]any{"client_id": c.ClientID, "email": c.User.Email, "password": "wrong"}
	expect(t, "a wrong password", post(t, c, Login, login), 401, "invalid_credentials")
	login["remember_device"] = true
	expect(t, "an unknown member", post(t, c, Login, login), 400, "invalid_json")
	expect(t, "an unknown application", post(t, c, Login, map[string]any{"client_id": "other"}), 401, "invalid_client")
	expect(t, "text", do(t, newRequest(t, "POST", c.URL+Login, "application/json", []byte("{"))), 400, "invalid_json")
	expect(t, "a form", do(t, newRequest(t, "POST", c.URL+Login, "application/x-www-form-urlencoded", nil)), 400, "unsupported_media_type")
	expect(t, "no route", get(t, c, "/api/v1/nothing", ""), 404, "route_not_found")
	expect(t, "authorize for an unknown application", post(t, c, Authorize, map[string]any{"client_id": "other"}), 400, "invalid_client")
	expect(t, "introspection by a public application", post(t, c, Introspect, map[string]any{"client_id": c.ClientID, "token": "x"}), 401, "invalid_client")

	register := map[string]any{"client_id": c.ClientID, "email": "new@example.com", "password": "short"}
	r := post(t, c, Register, register)
	expect(t, "a short password", r, 400, "validation_failed")
	if !strings.Contains(r.text, `"details":{"password":`) {
		t.Errorf("no details in %s", r.text)
	}
	register["password"] = "long enough"
	expect(t, "a new user", post(t, c, Register, register), 201, "")
	expect(t, "the same user", post(t, c, Register, register), 409, "email_taken")

	// http.ServeMux would answer this with a redirect to the cleaned path.
	req := newRequest(t, "GET", c.URL, "", nil)
	req.URL.Opaque = "/a/../b"
	expect(t, "a path with dots", do(t, req), 404, "route_not_found")
	log := c.Requests()
	if last := log[len(log)-1]; last.URI != "/a/../b" {
		t.Errorf("the log has %q", last.URI)
	}
}

func TestTheSecondStepOfASignIn(t *testing.T) {
	c := New(t)
	r := post(t, c, Login, map[string]any{"client_id": c.ClientID, "email": c.MFAUser.Email, "password": c.MFAUser.Password})
	expect(t, "the password", r, 401, "mfa_required")
	details := r.body["error"].(map[string]any)["details"].(map[string]any)
	step := map[string]any{"client_id": c.ClientID, "mfa_token": details["mfa_token"], "mfa_code": "000000"}
	expect(t, "a wrong code", post(t, c, LoginMFA, step), 401, "invalid_mfa_code")
	step["mfa_code"] = c.MFAUser.MFACode
	expect(t, "the code", post(t, c, LoginMFA, step), 200, "")
	expect(t, "the token again", post(t, c, LoginMFA, step), 401, "invalid_mfa_token")
}

func TestAConfidentialApplicationNeedsItsSecret(t *testing.T) {
	c := NewWith(t, Options{ClientSecret: "s:ecret", TrackDevices: true})
	expect(t, "no secret", post(t, c, Login, map[string]any{"client_id": c.ClientID, "email": c.User.Email, "password": c.User.Password}), 401, "invalid_client")

	basic := func(route string, body map[string]any) reply {
		text, _ := json.Marshal(body)
		req := newRequest(t, "POST", c.URL+route, "application/json", text)
		req.SetBasicAuth(c.ClientID, "s:ecret")
		return do(t, req)
	}
	tokens := basic(Login, map[string]any{"email": c.User.Email, "password": c.User.Password})
	expect(t, "login", tokens, 200, "")
	device := tokens.data()["device"].(map[string]any)
	again := basic(Login, map[string]any{"email": c.User.Email, "password": c.User.Password, "device_token": device["token"]})
	if known := again.data()["device"].(map[string]any); known["id"] != device["id"] || known["token"] != nil {
		t.Errorf("a known device came back as %v", known)
	}

	info := basic(Introspect, map[string]any{"token": tokens.data()["access_token"]})
	if info.data()["active"] != true || info.data()["client_id"] != c.ClientID {
		t.Errorf("introspection gave %s", info.text)
	}
	if other := basic(Introspect, map[string]any{"token": "x"}); other.data()["active"] != false || len(other.data()) != 1 {
		t.Errorf("introspection of nothing gave %s", other.text)
	}
	r := postForm(t, c, url.Values{"grant_type": {"client_credentials"}, "client_id": {c.ClientID}, "client_secret": {"s:ecret"}})
	expect(t, "client credentials", r, 200, "")
}

func TestTheCodeFlow(t *testing.T) {
	c := New(t)
	challenge := sha256.Sum256([]byte("verifier"))
	request := map[string]any{
		"client_id": c.ClientID, "redirect_uri": "https://app.example.com/cb", "response_type": "code", "state": "st", "scope": "openid", "nonce": "n",
		"code_challenge": base64.RawURLEncoding.EncodeToString(challenge[:]), "code_challenge_method": "S256",
		"email": c.User.Email, "password": c.User.Password,
	}
	form := func() url.Values {
		r := post(t, c, Authorize, request)
		expect(t, "authorize", r, 200, "")
		if to := str(r.data(), "redirect_to"); !strings.HasPrefix(to, "https://app.example.com/cb?") || str(r.data(), "state") != "st" || str(r.data(), "iss") != c.Issuer {
			t.Errorf("authorize gave %s", r.text)
		}
		return url.Values{
			"grant_type": {"authorization_code"}, "client_id": {c.ClientID}, "code": {str(r.data(), "code")},
			"redirect_uri": {"https://app.example.com/cb"}, "code_verifier": {"verifier"},
		}
	}
	good := form()
	tokens := postForm(t, c, good)
	expect(t, "the exchange", tokens, 200, "")
	claims, err := jwt.Verify(str(tokens.body, "id_token"), c.keySet().KeyFunc(), jwt.Validation{Issuer: c.Issuer, Audience: c.ClientID})
	if err != nil || claims.Nonce != "n" || !claims.IsIDToken() {
		t.Errorf("the ID token: %v, %+v", err, claims)
	}
	expect(t, "the code again", postForm(t, c, good), 400, "invalid_grant")
	other := form()
	other.Set("code_verifier", "another")
	expect(t, "another verifier", postForm(t, c, other), 400, "invalid_grant")
	expect(t, "a refresh", postForm(t, c, url.Values{"grant_type": {"refresh_token"}, "client_id": {c.ClientID}, "refresh_token": {str(tokens.body, "refresh_token")}}), 200, "")
	expect(t, "another grant", postForm(t, c, url.Values{"grant_type": {"password"}}), 400, "unsupported_grant_type")

	request["mfa_token"] = "x"
	expect(t, "both steps at once", post(t, c, Authorize, request), 400, "invalid_request")
	delete(request, "mfa_token")
	request["response_type"] = "token"
	expect(t, "another response type", post(t, c, Authorize, request), 400, "unsupported_response_type")
}

func TestTokensAndTheKeySet(t *testing.T) {
	c := New(t)
	keys := func() jwt.KeyFunc {
		var set jwt.JWKS
		if err := json.Unmarshal([]byte(get(t, c, JWKS, "").text), &set); err != nil {
			t.Fatal(err)
		}
		return set.KeyFunc()
	}
	old := c.SignAccessToken(nil)
	valid := jwt.Validation{Issuer: c.Issuer, Audience: c.ClientID}
	for _, alg := range jwt.Algorithms() {
		token, err := Sign(c.Key(), string(alg), nil, c.AccessClaims(nil))
		if err != nil {
			t.Fatal(err)
		}
		if claims, err := jwt.Verify(token, keys(), valid); err != nil || claims.TokenUse != "access" || claims.Subject != c.User.ID {
			t.Errorf("%s: %v, %+v", alg, err, claims)
		}
	}
	if _, err := jwt.Verify(c.SignAccessToken(map[string]any{"exp": 1}), keys(), valid); !errors.Is(err, jwt.ErrExpired) {
		t.Errorf("a changed claim: %v", err)
	}
	if _, err := jwt.Verify(c.SignIDToken(map[string]any{"sub": 7}), keys(), valid); !errors.Is(err, jwt.ErrMalformed) {
		t.Errorf("a claim of the wrong type: %v", err)
	}
	unnamed, err := Sign(c.Key(), "RS256", map[string]any{"kid": nil}, c.AccessClaims(map[string]any{"nbf": nil}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := jwt.Verify(unnamed, keys(), valid); !errors.Is(err, jwt.ErrUnknownKey) {
		t.Errorf("a token without a key ID: %v", err)
	}

	c.RotateKey(false)
	if _, err := jwt.Verify(old, keys(), valid); err != nil {
		t.Errorf("a token of the older key: %v", err)
	}
	c.RotateKey(true)
	if _, err := jwt.Verify(old, keys(), valid); !errors.Is(err, jwt.ErrUnknownKey) {
		t.Errorf("a token of a retired key: %v", err)
	}
	if _, err := jwt.Verify(c.SignAccessToken(nil), keys(), valid); err != nil {
		t.Errorf("a token of the newest key: %v", err)
	}
	before := c.JWKSFetches()
	c.FailJWKS(true)
	if r := get(t, c, JWKS, ""); r.status != 503 || c.JWKSFetches() != before+1 {
		t.Errorf("a failing key set gave %d", r.status)
	}
	c.FailJWKS(false)
	expect(t, "the key set again", get(t, c, JWKS, ""), 200, "")
}

func TestTheControls(t *testing.T) {
	c := New(t)
	login := map[string]any{"client_id": c.ClientID, "email": c.User.Email, "password": c.User.Password}

	c.FailNext(Login, 429, Failure{Header: map[string]string{"Retry-After": "7"}})
	r := post(t, c, Login, login)
	expect(t, "a planned failure", r, 429, "rate_limited")
	if r.header.Get("Retry-After") != "7" || r.header.Get("X-Request-ID") == "" {
		t.Errorf("its headers are %v", r.header)
	}
	c.AlterNext(Login, func(data map[string]any) { data["token_type"] = "other" })
	if r := post(t, c, Login, login); str(r.data(), "token_type") != "other" {
		t.Errorf("an altered answer is %s", r.text)
	}
	if r := post(t, c, Login, login); r.status != 200 || str(r.data(), "token_type") != "Bearer" {
		t.Errorf("the one after it is %d %s", r.status, r.text)
	}
	c.RedirectNext(Login, 308, "https://evil.example/")
	if r := post(t, c, Login, login); r.status != 308 || r.header.Get("Location") != "https://evil.example/" {
		t.Errorf("a redirect gave %d", r.status)
	}
	if r := get(t, c, Garbage, ""); r.status != 200 || r.text != "not json" {
		t.Errorf("garbage gave %d %q", r.status, r.text)
	}
	if r := get(t, c, Redirect, ""); r.status != 307 {
		t.Errorf("redirect gave %d", r.status)
	}

	// A dropped answer: the refresh token is spent all the same.
	token := str(signIn(t, c), "refresh_token")
	refresh, _ := json.Marshal(map[string]any{"client_id": c.ClientID, "refresh_token": token})
	c.DropNext(Refresh)
	if res, err := noRedirects.Do(newRequest(t, "POST", c.URL+Refresh, "application/json", refresh)); err == nil {
		res.Body.Close()
		t.Error("a dropped answer arrived")
	}
	if seen := c.RequestsTo(Refresh); len(seen) != 1 || !seen[0].Answered || seen[0].Delivered || seen[0].Status != 200 {
		t.Errorf("the log of a dropped answer is %+v", seen)
	}
	expect(t, "the token after that", post(t, c, Refresh, map[string]any{"client_id": c.ClientID, "refresh_token": token}), 401, "refresh_token_reused")

	// Held requests end with their caller, and with the test.
	c.Delay(Login, time.Hour)
	c.StallJWKS(true)
	for _, target := range []string{Login, JWKS} {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		req := newRequest(t, "POST", c.URL+target, "application/json", []byte("{}"))
		if res, err := noRedirects.Do(req.WithContext(ctx)); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%s: %v, %v", target, res, err)
		}
		cancel()
	}
}

func TestLogoutNeedsATokenOfEitherKind(t *testing.T) {
	c := New(t)
	for name, body := range map[string]map[string]any{
		"no token": {"client_id": c.ClientID}, "an empty token": {"client_id": c.ClientID, "refresh_token": ""}, "no application": {},
	} {
		expect(t, name, post(t, c, Logout, body), 401, "unauthenticated")
	}
	expect(t, "an unknown token", post(t, c, Logout, map[string]any{"client_id": c.ClientID, "refresh_token": "rt_unknown"}), 204, "")

	// Without a refresh token the bearer token names the session, and the application is
	// not asked for.
	tokens := signIn(t, c)
	logout := func(bearer string) reply {
		req := newRequest(t, "POST", c.URL+Logout, "", nil)
		req.Header.Set("Authorization", "Bearer "+bearer)
		return do(t, req)
	}
	expect(t, "a bearer token that is none", logout("x"), 401, "invalid_token")
	expect(t, "a bearer token", logout(str(tokens, "access_token")), 204, "")
	expect(t, "the token after that", get(t, c, Me, str(tokens, "access_token")), 401, "invalid_token")
	expect(t, "the bearer token again", logout(str(tokens, "access_token")), 401, "invalid_token")
}

func TestAUserTokenNeedsALiveSessionOfItsUser(t *testing.T) {
	c := NewWith(t, Options{ClientSecret: "secret"})
	active := func(token string) any {
		t.Helper()
		r := post(t, c, Introspect, map[string]any{"client_id": c.ClientID, "client_secret": "secret", "token": token})
		expect(t, "introspection", r, 200, "")
		return r.data()["active"]
	}
	good := c.SignAccessToken(nil)
	expect(t, "a token signed for a test", get(t, c, Me, good), 200, "")
	if active(good) != true {
		t.Error("a token signed for a test is not active")
	}
	for name, changes := range map[string]map[string]any{
		"no session": {"sid": nil}, "an unknown session": {"sid": "other"}, "another user's session": {"sub": c.MFAUser.ID}, "no tenant": {"tid": nil},
	} {
		token := c.SignAccessToken(changes)
		expect(t, name, get(t, c, Me, token), 401, "invalid_token")
		if active(token) != false {
			t.Errorf("%s: the token is active", name)
		}
	}

	// The application's own token has no session. It is active, and is nobody's profile.
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {c.ClientID}, "client_secret": {"secret"}}
	own := str(postForm(t, c, form).body, "access_token")
	if active(own) != true {
		t.Error("a client-credentials token is not active")
	}
	expect(t, "the application's own token", get(t, c, Me, own), 401, "invalid_token")

	c.Disable(c.User.Email)
	expect(t, "a disabled user's token", get(t, c, Me, good), 401, "invalid_token")
	if active(good) != false {
		t.Error("a disabled user's token is active")
	}
}

func TestADisabledUserCannotSignIn(t *testing.T) {
	c := New(t)
	login := map[string]any{"client_id": c.ClientID, "email": c.User.Email, "password": c.User.Password}
	first := post(t, c, Login, map[string]any{"client_id": c.ClientID, "email": c.MFAUser.Email, "password": c.MFAUser.Password})
	details := first.body["error"].(map[string]any)["details"].(map[string]any)
	challenge := sha256.Sum256([]byte("verifier"))
	authorize := map[string]any{
		"client_id": c.ClientID, "redirect_uri": "https://app.example.com/cb", "response_type": "code",
		"code_challenge": base64.RawURLEncoding.EncodeToString(challenge[:]), "code_challenge_method": "S256",
		"email": c.User.Email, "password": c.User.Password,
	}
	code := str(post(t, c, Authorize, authorize).data(), "code")
	c.Disable(c.User.Email)
	c.Disable(c.MFAUser.Email)

	expect(t, "login", post(t, c, Login, login), 403, "account_disabled")
	expect(t, "authorize", post(t, c, Authorize, authorize), 403, "account_disabled")
	expect(t, "the second step", post(t, c, LoginMFA, map[string]any{"client_id": c.ClientID, "mfa_token": details["mfa_token"], "mfa_code": c.MFAUser.MFACode}), 401, "invalid_mfa_token")
	expect(t, "a code from before", postForm(t, c, url.Values{
		"grant_type": {"authorization_code"}, "client_id": {c.ClientID}, "code": {code}, "redirect_uri": {"https://app.example.com/cb"}, "code_verifier": {"verifier"},
	}), 400, "invalid_grant")
	// Only who knows the password is told.
	login["password"] = "wrong"
	expect(t, "a wrong password", post(t, c, Login, login), 401, "invalid_credentials")
}
